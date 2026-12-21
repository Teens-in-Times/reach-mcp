  // Deterministic `tools` Proxy (single-arg shortcuts, v2.0 migration hints, Lean Layer 2 formatter) and `inDir(dir)`.
  const WINDOWS_ABS_RE = /^[A-Za-z]:[\\/]/;
  const FILE_URI_RE = /^file:\/\//i;
  const MULTI_SLASH_RE = /\/{2,}/g;
  const CWD_TOOLS = new NativeSet([
    "read",
    "glob",
    "grep",
    "write",
    "edit",
    "apply_patch",
    "delete",
    "rename",
    "shell",
    "recover",
    "proc_open",
  ]);
  const REMOVED_V1_HINTS = setPrototypeOf(
    {
      read_many: "tools.read_many was removed in v2.0. Use Promise.all(paths.map(p => tools.read(p))).",
      poll: "tools.poll was removed in v2.0. tools.shell() awaits completion; for yielded cells or persistent procs use outer Wait({ id }) or tools.proc_read({ id }).",
      tasks: "tools.tasks was removed in v2.0. Use outer Wait({}) to list active cells and persistent procs.",
      cancel: "tools.cancel was removed in v2.0. Use outer Cancel({ id }) for yielded cells (c_*) or persistent procs (p_*).",
      input: "tools.input was removed in v2.0. Pass stdin to tools.shell({ command, stdin }) or use tools.proc_send({ id, text }) on a persistent proc.",
      terminal_open: "tools.terminal_open was removed in v2.0. Use tools.proc_open({ pty: true, ... }).",
      terminal_read: "tools.terminal_read was removed in v2.0. Use tools.proc_read({ id, ... }).",
      terminal_input: "tools.terminal_input was removed in v2.0. Use tools.proc_send({ id, text, key, wait_ms }).",
      terminal_resize: "tools.terminal_resize was removed in v2.0. Use tools.proc_send({ id, resize: { cols, rows } }).",
      terminal_close: "tools.terminal_close was removed in v2.0. Use outer Cancel({ id }).",
      terminals: "tools.terminals was removed in v2.0. Use outer Wait({}) to list active cells and persistent procs.",
    },
    null,
  );
  const TOOL_ALIASES = setPrototypeOf(
    {
      ls: ["read", "glob"],
      dir: ["read", "glob"],
      list: ["read", "glob"],
      readdir: ["read", "glob"],
      cat: ["read"],
      open: ["read"],
      read_file: ["read"],
      readfile: ["read"],
      view: ["read"],
      rg: ["grep"],
      search: ["grep"],
      grep_files: ["grep"],
      grepfiles: ["grep"],
      ripgrep: ["grep"],
      find: ["glob"],
      find_files: ["glob"],
      findfiles: ["glob"],
      glob_files: ["glob"],
      globfiles: ["glob"],
      bash: ["shell"],
      exec: ["shell"],
      run: ["shell"],
      cmd: ["shell"],
      command: ["shell"],
      pwsh: ["shell"],
      powershell: ["shell"],
      rm: ["delete"],
      remove: ["delete"],
      unlink: ["delete"],
      del: ["delete"],
      mv: ["rename"],
      move: ["rename"],
      patch: ["apply_patch"],
      write_file: ["write"],
      writefile: ["write"],
      save: ["write"],
      edit_file: ["edit"],
      editfile: ["edit"],
      replace: ["edit"],
    },
    null,
  );
  const DIR_LIST_ALIASES = new NativeSet(["ls", "dir", "list", "readdir"]);

  function own(obj, key) {
    return obj && typeof obj === "object" && apply(hasOwn, obj, [key]) ? obj[key] : undefined;
  }

  function newArr() {
    return setPrototypeOf([], null);
  }

  function pushNull(arr, val) {
    arr[arr.length] = val;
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

  function formatSpillHint(r) {
    const spillKey = own(r, "spill_key");
    return typeof spillKey === "string" && spillKey.length > 0
      ? `[spill: load(${jsonStringify(spillKey)})]`
      : undefined;
  }

  function formatNativeToolResult(toolName, r) {
    if (!r || typeof r !== "object") return undefined;
    if (toolName === "shell") {
      const flags = newArr();
      const exitCode = own(r, "exit_code");
      if (exitCode !== undefined && exitCode !== null) pushNull(flags, `exit ${exitCode}`);
      if (own(r, "truncated") === true) pushNull(flags, "truncated");
      const spillKey = own(r, "spill_key");
      if (typeof spillKey === "string" && spillKey.length > 0) pushNull(flags, `spill=${spillKey}`);
      let out = `[shell ${apply(arrJoin, flags, [" "])}]`;
      const stdout = own(r, "stdout");
      if (typeof stdout === "string" && stdout.length > 0) out += `\n${stdout}`;
      const stderr = own(r, "stderr");
      if (typeof stderr === "string" && stderr.length > 0) out += `\n[stderr]\n${stderr}`;
      const errCtx = own(r, "error_context");
      if (isArray(errCtx) && errCtx.length > 0) {
        for (let i = 0; i < errCtx.length; i++) {
          const ctx = errCtx[i];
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
      const spillHint = formatSpillHint(r);
      if (spillHint) out += `\n${spillHint}`;
      return out;
    }
    if (toolName === "read") {
      const rPath = own(r, "path") || "";
      const rSha = own(r, "sha256");
      const rText = own(r, "text");
      if (typeof rText === "string") {
        const meta = newArr();
        if (rSha) pushNull(meta, rSha);
        const nextOff = own(r, "next_offset");
        if (typeof nextOff === "number") pushNull(meta, `next_offset=${nextOff}`);
        if (own(r, "long_lines_truncated") === true) pushNull(meta, "long_lines_truncated");
        const hdr = `${rPath}${meta.length > 0 ? ` (${apply(arrJoin, meta, [", "])})` : ""}`;
        return `${hdr}\n${rText}`;
      }
      const rDiff = own(r, "diff");
      if (typeof rDiff === "string") {
        return `${rPath} [diff${rSha ? ` ${rSha}` : ""}]\n${rDiff}`;
      }
      if (own(r, "unchanged") === true) {
        return `${rPath} [unchanged${rSha ? ` ${rSha}` : ""}]`;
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
        const meta = newArr();
        pushNull(meta, mimeType);
        const w = own(r, "width");
        const h = own(r, "height");
        if (typeof w === "number" && typeof h === "number") pushNull(meta, `${w}x${h}`);
        const bytes = own(r, "bytes");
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
          const e = entries[i];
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
          const f = files[i];
          const fLang = own(f, "language");
          pushNull(lines, `${own(f, "path")}${fLang ? ` (${fLang})` : ""}`);
          const fSyms = own(f, "symbols");
          if (isArray(fSyms)) {
            for (let j = 0; j < fSyms.length; j++) {
              const sym = fSyms[j];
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
          const sym = symbols[i];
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
    const gMatches = toolName === "glob" ? own(r, "matches") : undefined;
    if (toolName === "glob" && isArray(gMatches)) {
      const lines = newArr();
      for (let i = 0; i < gMatches.length; i++) {
        const m = own(gMatches, i);
        if (m && typeof m === "object") {
          const p = own(m, "path");
          if (p !== undefined && p !== null) pushNull(lines, NativeString(p));
        }
      }
      const shownCount = lines.length;
      const skipped = own(r, "skipped");
      const hasSkipped = typeof skipped === "number" && skipped > 0;
      const isTrunc = own(r, "truncated") === true;
      if (isTrunc || hasSkipped) {
        const footer = newArr();
        if (isTrunc) pushNull(footer, `truncated; ${shownCount} shown`);
        if (hasSkipped) pushNull(footer, `skipped=${skipped}`);
        pushNull(lines, `[${apply(arrJoin, footer, [", "])}]`);
      }
      const spillHint = formatSpillHint(r);
      if (spillHint) pushNull(lines, spillHint);
      return lines.length > 0 ? apply(arrJoin, lines, ["\n"]) : "[no matches]";
    }
    const matches = toolName === "grep" ? own(r, "matches") : undefined;
    if (toolName === "grep" && isArray(matches)) {
      const lines = newArr();
      for (let i = 0; i < matches.length; i++) {
        const m = own(matches, i);
        if (!m || typeof m !== "object") continue;
        const mLine = own(m, "line");
        const mPath = own(m, "path");
        if (mLine !== undefined && mLine !== null) {
          const encl = own(m, "enclosing_symbol");
          const symTag = encl ? ` [${encl}]` : "";
          const lineTruncTag = own(m, "line_truncated") === true ? " [truncated]" : "";
          const snip = own(m, "snippet");
          if (typeof snip === "string" && snip.length > 0) {
            pushNull(lines, `${mPath}:${mLine}${symTag}${lineTruncTag}:\n${snip}`);
          } else {
            pushNull(lines, `${mPath}:${mLine}${symTag}: ${own(m, "text") || ""}${lineTruncTag}`);
          }
        } else {
          pushNull(lines, `${mPath}`);
        }
      }
      const shownCount = lines.length;
      const fh = own(r, "file_hashes");
      if (fh && typeof fh === "object") {
        const fhKeys = objectKeys(fh);
        if (fhKeys.length > 0) {
          const pairs = newArr();
          for (let i = 0; i < fhKeys.length; i++) {
            const k = fhKeys[i];
            pushNull(pairs, `${k}=${fh[k]}`);
          }
          pushNull(lines, `[hashes: ${apply(arrJoin, pairs, [", "])}]`);
        }
      }
      const skipped = own(r, "skipped");
      const hasSkipped = typeof skipped === "number" && skipped > 0;
      const isTrunc = own(r, "truncated") === true;
      if (isTrunc || hasSkipped) {
        const footer = newArr();
        if (isTrunc) pushNull(footer, `truncated; ${shownCount} shown`);
        if (hasSkipped) pushNull(footer, `skipped=${skipped}`);
        pushNull(lines, `[${apply(arrJoin, footer, [", "])}]`);
      }
      const spillHint = formatSpillHint(r);
      if (spillHint) pushNull(lines, spillHint);
      return lines.length > 0 ? apply(arrJoin, lines, ["\n"]) : "[no matches]";
    }
    if (toolName === "recover") {
      const srcTask = own(r, "source_task_id");
      if (typeof srcTask === "string") {
        const parts = newArr();
        pushNull(parts, `[recover inspect ${srcTask}]`);
        const rFiles = own(r, "files");
        if (isArray(rFiles)) {
          for (let i = 0; i < rFiles.length; i++) {
            const f = own(rFiles, i);
            if (f && typeof f === "object") {
              const fPath = own(f, "path");
              const flags = newArr();
              if (own(f, "matches_before") === true) pushNull(flags, "before");
              if (own(f, "matches_proposed") === true) pushNull(flags, "proposed");
              pushNull(
                parts,
                `${fPath !== undefined && fPath !== null ? NativeString(fPath) : ""}${flags.length > 0 ? ` [${apply(arrJoin, flags, [", "])}]` : ""}`,
              );
            }
          }
        }
        const spillHint = formatSpillHint(r);
        if (spillHint) pushNull(parts, spillHint);
        return apply(arrJoin, parts, ["\n"]);
      }
    }
    if (toolName === "info") {
      const srv = own(r, "server");
      if (typeof srv === "string") {
        const parts = newArr();
        const ver = own(r, "version");
        const os = own(r, "os");
        const sh = own(r, "shell");
        const envMeta = newArr();
        if (typeof os === "string" && os.length > 0) pushNull(envMeta, os);
        if (typeof sh === "string" && sh.length > 0) pushNull(envMeta, `shell=${sh}`);
        pushNull(
          parts,
          `${srv}${typeof ver === "string" && ver.length > 0 ? ` ${ver}` : ""}${envMeta.length > 0 ? ` (${apply(arrJoin, envMeta, [", "])})` : ""}`,
        );
        const cwd = own(r, "default_cwd");
        if (typeof cwd === "string" && cwd.length > 0) pushNull(parts, `cwd=${cwd}`);
        const principal = own(r, "principal");
        const scopes = own(r, "scopes");
        const authMeta = newArr();
        if (typeof principal === "string" && principal.length > 0) {
          pushNull(authMeta, `principal=${principal}`);
        }
        if (isArray(scopes) && scopes.length > 0) {
          const cleanScopes = newArr();
          for (let i = 0; i < scopes.length; i++) {
            const s = own(scopes, i);
            if (typeof s === "string") pushNull(cleanScopes, s);
          }
          if (cleanScopes.length > 0) {
            pushNull(authMeta, `scopes=[${apply(arrJoin, cleanScopes, [", "])}]`);
          }
        }
        if (authMeta.length > 0) pushNull(parts, apply(arrJoin, authMeta, [" "]));
        const pathMode = own(r, "path_mode");
        const roots = own(r, "roots");
        const pathMeta = newArr();
        if (typeof pathMode === "string" && pathMode.length > 0) {
          pushNull(pathMeta, `path_mode=${pathMode}`);
        }
        if (isArray(roots) && roots.length > 0) {
          const cleanRoots = newArr();
          for (let i = 0; i < roots.length; i++) {
            const rt = own(roots, i);
            if (typeof rt === "string") pushNull(cleanRoots, rt);
          }
          if (cleanRoots.length > 0) {
            pushNull(pathMeta, `roots=[${apply(arrJoin, cleanRoots, [", "])}]`);
          }
        }
        if (pathMeta.length > 0) pushNull(parts, apply(arrJoin, pathMeta, [" "]));
        const runMeta = newArr();
        const pm = own(r, "prompt_mode");
        if (typeof pm === "string" && pm.length > 0) pushNull(runMeta, `prompt=${pm}`);
        const ts = own(r, "tool_surface");
        if (typeof ts === "string" && ts.length > 0) pushNull(runMeta, `surface=${ts}`);
        const je = own(r, "js_engine");
        if (typeof je === "string" && je.length > 0) pushNull(runMeta, `js=${je}`);
        const ptyFlag = own(r, "pty");
        if (typeof ptyFlag === "boolean") pushNull(runMeta, `pty=${ptyFlag}`);
        if (runMeta.length > 0) pushNull(parts, apply(arrJoin, runMeta, [" "]));
        const tb = own(r, "terminal_backend");
        if (tb && typeof tb === "object") {
          const impl = own(tb, "implementation");
          const avail = own(tb, "available");
          if (typeof impl === "string" || typeof avail === "boolean") {
            pushNull(
              parts,
              `pty_backend=${typeof impl === "string" ? impl : "unknown"}${typeof avail === "boolean" ? ` (available=${avail})` : ""}`,
            );
          }
        }
        const spillHint = formatSpillHint(r);
        if (spillHint) pushNull(parts, spillHint);
        return apply(arrJoin, parts, ["\n"]);
      }
    }
    const rStatus = own(r, "status");
    if (
      (toolName === "edit" || toolName === "write" || toolName === "delete" || toolName === "rename" || toolName === "apply_patch" || toolName === "recover") &&
      typeof rStatus === "string"
    ) {
      const rOutcome = own(r, "outcome");
      const rSha = own(r, "sha256");
      const hdr = `${rStatus}${rOutcome ? ` (${rOutcome})` : ""}${rSha ? ` ${rSha}` : ""}${own(r, "recovery_available") === true ? " [recovery]" : ""}`;
      const parts = newArr();
      pushNull(parts, hdr);
      const rFiles = own(r, "files");
      if (isArray(rFiles) && rFiles.length > 0) {
        for (let i = 0; i < rFiles.length; i++) {
          const f = rFiles[i];
          const fm = own(f, "matched_by");
          const fs = own(f, "sha256");
          pushNull(parts, `${own(f, "path")} [${own(f, "outcome")}${fm ? `/${fm}` : ""}${fs ? ` ${fs}` : ""}]`);
          const fDiff = own(f, "diff");
          if (typeof fDiff === "string" && fDiff.length > 0) pushNull(parts, fDiff);
          if (own(f, "diff_truncated") === true) pushNull(parts, "[diff truncated]");
          const fErrMsg = own(own(f, "error"), "message");
          if (typeof fErrMsg === "string" && fErrMsg.length > 0) {
            pushNull(parts, `[error] ${fErrMsg}`);
          }
        }
      }
      const rErrMsg = own(own(r, "error"), "message");
      if (typeof rErrMsg === "string" && rErrMsg.length > 0) {
        pushNull(parts, `[error] ${rErrMsg}`);
      }
      const spillHint = formatSpillHint(r);
      if (spillHint) pushNull(parts, spillHint);
      return apply(arrJoin, parts, ["\n"]);
    }
    if (toolName === "proc_open" || toolName === "proc_read" || toolName === "proc_send") {
      const hdrTags = newArr();
      pushNull(hdrTags, own(r, "id") || "proc");
      const state = own(r, "state");
      if (state) pushNull(hdrTags, state);
      if (own(r, "pty") === true) {
        const rows = own(r, "rows");
        const cols = own(r, "cols");
        pushNull(hdrTags, typeof rows === "number" && typeof cols === "number" ? `pty ${rows}x${cols}` : "pty");
      }
      const pid = own(r, "pid");
      if (typeof pid === "number") pushNull(hdrTags, `pid=${pid}`);
      const delivery = own(r, "delivery");
      if (delivery && delivery !== state) pushNull(hdrTags, delivery);
      if (own(r, "resized") === true) pushNull(hdrTags, "resized");
      if (own(r, "eof_sent") === true) pushNull(hdrTags, "eof");
      const exitCode = own(r, "exit_code");
      if (exitCode !== undefined && exitCode !== null) pushNull(hdrTags, `exit=${exitCode}`);
      const stream = own(r, "stream");
      if (stream && typeof stream === "object") {
        const nextC = own(stream, "next_cursor");
        const endC = own(stream, "end_cursor");
        if (typeof nextC === "number" && typeof endC === "number") {
          pushNull(hdrTags, `cursor=${nextC}/${endC}`);
        }
      }
      const parts = newArr();
      pushNull(parts, `[${apply(arrJoin, hdrTags, [" "])}]`);
      let hasBody = false;
      const screen = own(r, "screen");
      if (screen && typeof screen === "object") {
        const sb = own(screen, "scrollback");
        if (isArray(sb) && sb.length > 0) {
          pushNull(parts, `--- scrollback (${sb.length} lines) ---`);
          pushNull(parts, apply(arrJoin, sb, ["\n"]));
          hasBody = true;
        }
        const scLines = own(screen, "lines");
        if (isArray(scLines)) {
          let lastNonEmpty = scLines.length;
          while (lastNonEmpty > 0 && typeof scLines[lastNonEmpty - 1] === "string" && apply(strTrim, scLines[lastNonEmpty - 1], []).length === 0) {
            lastNonEmpty--;
          }
          const trimmedLines = newArr();
          for (let i = 0; i < lastNonEmpty; i++) pushNull(trimmedLines, scLines[i]);
          if (trimmedLines.length > 0) {
            pushNull(parts, apply(arrJoin, trimmedLines, ["\n"]));
            hasBody = true;
          }
        }
      }
      if (stream && typeof stream === "object") {
        const streamText = own(stream, "text");
        const dataB64 = own(stream, "data_base64");
        let decoded = "";
        if (typeof streamText === "string") {
          decoded = streamText;
        } else if (typeof dataB64 === "string") {
          decoded = decodeBase64Utf8(dataB64);
        }
        if (decoded.length > 0) {
          pushNull(parts, decoded);
          hasBody = true;
        }
        const meta = newArr();
        const gap = own(stream, "gap");
        if (gap && typeof gap === "object") {
          pushNull(meta, `gap=${own(gap, "from")}..${own(gap, "to")}`);
        }
        if (own(stream, "has_more") === true) pushNull(meta, "has_more");
        if (meta.length > 0) {
          pushNull(parts, `[stream next=${own(stream, "next_cursor")} end=${own(stream, "end_cursor")} ${apply(arrJoin, meta, [" "])}]`);
          hasBody = true;
        }
      }
      const errMsg = own(own(r, "error"), "message");
      if (typeof errMsg === "string" && errMsg.length > 0) {
        pushNull(parts, `[error] ${errMsg}`);
        hasBody = true;
      }
      if (!hasBody && toolName === "proc_read") {
        pushNull(parts, "[unchanged]");
      }
      return apply(arrJoin, parts, ["\n"]);
    }
    return undefined;
  }

  function attachLeanFormatter(toolName, res) {
    if (res && typeof res === "object" && !isArray(res)) {
      try {
        defineProperty(res, LEAN_FORMAT_SYM, {
          value: function () {
            return formatNativeToolResult(toolName, this);
          },
          enumerable: false,
          writable: false,
          configurable: false,
        });
      } catch {
        // Frozen or non-extensible object: skip tagging cleanly.
      }
    }
    return res;
  }

  function isAbsPath(p) {
    return (
      apply(strStartsWith, p, ["/"]) ||
      apply(strStartsWith, p, ["\\"]) ||
      apply(regexTest, WINDOWS_ABS_RE, [p]) ||
      p === "~" ||
      apply(strStartsWith, p, ["~/"]) ||
      apply(strStartsWith, p, ["~\\"]) ||
      apply(regexTest, FILE_URI_RE, [p])
    );
  }

  function joinDir(base, sub) {
    if (isAbsPath(sub)) {
      return sub;
    }
    let s = sub;
    while (apply(strStartsWith, s, ["./"]) || apply(strStartsWith, s, [".\\"])) {
      s = apply(strSlice, s, [2]);
    }
    if (s === ".") {
      s = "";
    }
    s = apply(regexReplace, MULTI_SLASH_RE, [s, "/"]);
    if (base === "." || base === "./" || base === ".\\") {
      return s || ".";
    }
    if (!s) {
      return base;
    }
    let b = base;
    while (
      b.length > 1 &&
      (apply(strEndsWith, b, ["/"]) || apply(strEndsWith, b, ["\\"])) &&
      !(b.length === 3 && apply(regexTest, WINDOWS_ABS_RE, [b]))
    ) {
      b = apply(strSlice, b, [0, -1]);
    }
    const sep = apply(strEndsWith, b, ["/"]) || apply(strEndsWith, b, ["\\"]) ? "" : "/";
    return `${b}${sep}${s}`;
  }

  function validateDirArg(dir) {
    if (typeof dir !== "string" || apply(strTrim, dir, []).length === 0) {
      throw new NativeTypeError("inDir(dir) requires a non-empty string path");
    }
    return dir;
  }

  function wrapTools(mutatingOrExecTools) {
    const isUnifiedSurface = arguments[1] === "unified";
    const MUTATING_OR_EXEC_TOOLS = new NativeSet();
    if (isArray(mutatingOrExecTools)) {
      for (let i = 0; i < mutatingOrExecTools.length; i++) {
        apply(setAdd, MUTATING_OR_EXEC_TOOLS, [mutatingOrExecTools[i]]);
      }
    }
    const rawTools = globalThis.tools;
    const rawMap = setPrototypeOf({}, null);
    if (rawTools && typeof rawTools === "object") {
      for (const name of objectKeys(rawTools)) {
        const fn = rawTools[name];
        if (typeof fn === "function") {
          rawMap[name] = fn;
        }
      }
      freeze(rawTools);
    }
    freeze(rawMap);

    const availNames = objectKeys(rawMap);
    const availSummary = availNames.length > 0 ? apply(arrJoin, availNames, [", "]) : "(none)";

    let sigByName = null;
    function getSigByName() {
      if (sigByName === null) {
        sigByName = setPrototypeOf({}, null);
        const allToolsList = isArray(globalThis.ALL_TOOLS) ? globalThis.ALL_TOOLS : [];
        for (let i = 0; i < allToolsList.length; i++) {
          const t = allToolsList[i];
          if (t && typeof t.name === "string" && typeof t.signature === "string" && t.signature) {
            sigByName[t.name] = t.signature;
          }
        }
      }
      return sigByName;
    }

    function formatSuggestedTool(name) {
      const sig = getSigByName()[name];
      return sig ? `tools.${sig}` : `tools.${name}`;
    }

    let readOnlyCell = null;
    function isReadOnlyCell() {
      if (readOnlyCell === null) {
        readOnlyCell = true;
        const allToolsList = isArray(globalThis.ALL_TOOLS) ? globalThis.ALL_TOOLS : [];
        for (let i = 0; i < allToolsList.length; i++) {
          const t = allToolsList[i];
          if (t && t.read_only === false) {
            readOnlyCell = false;
            break;
          }
        }
      }
      return readOnlyCell;
    }

    function unknownToolError(prop) {
      const propStr = NativeString(prop);
      const lower = apply(strToLowerCase, propStr, []);
      if (REMOVED_V1_HINTS[lower]) {
        return new NativeTypeError(REMOVED_V1_HINTS[lower]);
      }
      const targets = TOOL_ALIASES[lower];
      if (targets) {
        const available = [];
        for (let i = 0; i < targets.length; i++) {
          const name = targets[i];
          if (apply(hasOwn, rawMap, [name])) {
            apply(arrPush, available, [name]);
          }
        }
        if (available.length > 0) {
          if (
            apply(setHas, DIR_LIST_ALIASES, [lower]) &&
            available.length === 2 &&
            available[0] === "read" &&
            available[1] === "glob"
          ) {
            return new NativeTypeError(
              `Unknown tool tools.${propStr}. Use ${formatSuggestedTool("read")} (for directory listing) or ${formatSuggestedTool("glob")}.`,
            );
          }
          const formatted = apply(arrJoin, apply(arrMap, available, [formatSuggestedTool]), [" or "]);
          return new NativeTypeError(`Unknown tool tools.${propStr}. Use ${formatted}.`);
        }
        const targetList = apply(arrJoin, apply(arrMap, targets, [(n) => `tools.${n}`]), [" / "]);
        let hasRestrictedTarget = false;
        for (let i = 0; i < targets.length; i++) {
          if (apply(setHas, MUTATING_OR_EXEC_TOOLS, [targets[i]])) {
            hasRestrictedTarget = true;
            break;
          }
        }
        if (hasRestrictedTarget && isReadOnlyCell()) {
          return new NativeTypeError(
            isUnifiedSurface
              ? `Unknown tool tools.${propStr}. ${targetList} is not available in this read-only cell under current scopes. Available here: ${availSummary}`
              : `Unknown tool tools.${propStr}. ${targetList} is not available in this read-only Explore cell; use the Exec tool if permitted. Available here: ${availSummary}`,
          );
        }
        return new NativeTypeError(
          `Unknown tool tools.${propStr}. ${targetList} is not available in this cell. Available tools: ${availSummary}`,
        );
      }
      if (
        apply(setHas, MUTATING_OR_EXEC_TOOLS, [lower]) ||
        (lower === "sh" && apply(setHas, MUTATING_OR_EXEC_TOOLS, ["shell"]))
      ) {
        if (isReadOnlyCell()) {
          return new NativeTypeError(
            isUnifiedSurface
              ? `tools.${propStr} is not available in this read-only cell under current scopes. Available here: ${availSummary}`
              : `tools.${propStr} is not available in this read-only Explore cell; use the Exec tool if permitted. Available here: ${availSummary}`,
          );
        }
        return new NativeTypeError(
          `tools.${propStr} is not available under current scopes. Available here: ${availSummary}`,
        );
      }
      return new NativeTypeError(
        `Unknown tool tools.${propStr}. Available tools: ${availSummary}`,
      );
    }

    function invokeTool(toolName, args, scopedDir) {
      let targetName = toolName;
      let payload = args.length > 0 ? args[0] : undefined;

      if (toolName === "read") {
        if (typeof payload === "string") {
          payload = { path: payload };
        } else if (isArray(payload)) {
          throw new NativeTypeError(
            "tools.read(string[]) was removed in v2.0. Use Promise.all(paths.map(p => tools.read(p))).",
          );
        }
      } else if (toolName === "glob" && typeof payload === "string") {
        payload = { pattern: payload };
      } else if (toolName === "shell") {
        if (typeof payload === "string") {
          payload = { command: payload };
        } else if (isArray(payload)) {
          payload = { argv: payload };
        }
      } else if (toolName === "delete" && typeof payload === "string") {
        payload = { path: payload };
      } else if (
        toolName === "rename" &&
        args.length >= 2 &&
        typeof args[0] === "string" &&
        typeof args[1] === "string"
      ) {
        payload = { from: args[0], to: args[1] };
      }

      if (scopedDir !== null && apply(setHas, CWD_TOOLS, [targetName])) {
        if (payload === undefined || payload === null) {
          payload = { cwd: scopedDir };
        } else if (typeof payload === "object" && !isArray(payload)) {
          const existingCwd = apply(hasOwn, payload, ["cwd"]) ? payload.cwd : undefined;
          const existingDir = apply(hasOwn, payload, ["dir"]) ? payload.dir : undefined;
          if (
            (targetName === "glob" || targetName === "grep") &&
            typeof existingDir === "string"
          ) {
            const cwdEmpty =
              existingCwd === undefined ||
              existingCwd === null ||
              (typeof existingCwd === "string" && apply(strTrim, existingCwd, []) === "");
            if (cwdEmpty) {
              const trimmedDir = apply(strTrim, existingDir, []);
              const copy = objectAssign({}, payload, {
                cwd: trimmedDir === "" ? scopedDir : joinDir(scopedDir, trimmedDir),
              });
              delete copy.dir;
              payload = copy;
            }
          } else if (existingCwd === undefined || existingCwd === null) {
            payload = objectAssign({}, payload, { cwd: scopedDir });
          } else if (typeof existingCwd === "string") {
            const trimmedCwd = apply(strTrim, existingCwd, []);
            payload = objectAssign({}, payload, {
              cwd: trimmedCwd === "" ? scopedDir : joinDir(scopedDir, trimmedCwd),
            });
          }
        }
      }

      const promise = apply(rawMap[targetName], undefined, payload === undefined ? [] : [payload]);
      return apply(promiseThen, apply(promiseResolve, NativePromise, [promise]), [
        (res) => attachLeanFormatter(targetName, res),
      ]);
    }

    function createToolsView(scopedDir) {
      const wrappedTarget = {};
      for (const name of availNames) {
        wrappedTarget[name] = function (...args) {
          return invokeTool(name, args, scopedDir);
        };
      }
      freeze(wrappedTarget);

      const nestedInDir =
        scopedDir === null
          ? undefined
          : function inDir(sub) {
              return createToolsView(joinDir(scopedDir, validateDirArg(sub)));
            };

      return new Proxy(
        wrappedTarget,
        setPrototypeOf(
          {
            get(target, prop) {
              if (typeof prop === "symbol" || apply(hasOwn, target, [prop])) {
                return reflectGet(target, prop, target);
              }
              if (prop === "sh" && apply(hasOwn, target, ["shell"])) {
                return reflectGet(target, "shell", target);
              }
              if (prop === "help") {
                return helpImpl;
              }
              if (scopedDir !== null && prop === "inDir") {
                return nestedInDir;
              }
              if (
                prop === "then" ||
                prop === "toJSON" ||
                prop === "inspect" ||
                prop === "$$typeof"
              ) {
                return undefined;
              }
              if (prop === "valueOf" || prop === "toString" || prop === "constructor") {
                return reflectGet(target, prop, target);
              }
              throw unknownToolError(prop);
            },
            set() {
              return false;
            },
            defineProperty() {
              return false;
            },
            deleteProperty() {
              return false;
            },
          },
          null,
        ),
      );
    }

    const rootTools = createToolsView(null);
    defineProperty(globalThis, "tools", {
      value: rootTools,
      writable: false,
      enumerable: true,
      configurable: false,
    });
    defineProperty(globalThis, "inDir", {
      value: function inDir(dir) {
        return createToolsView(validateDirArg(dir));
      },
      writable: false,
      enumerable: true,
      configurable: false,
    });
  }

  // Synchronous on-demand tool documentation helper backed by `ALL_TOOLS`.
  function formatToolDoc(t) {
    let out = `tools.${t.signature}\n  ${t.description}`;
    if (isArray(t.params) && t.params.length > 0) {
      out += "\n  Params:";
      for (const p of t.params) {
        if (isArray(p) && p.length >= 2) {
          out += `\n    - ${p[0]}: ${p[1]}`;
        }
      }
    }
    return out;
  }

  function helpImpl(nameOrPrefix) {
    const list = isArray(globalThis.ALL_TOOLS) ? globalThis.ALL_TOOLS : [];
    const raw =
      nameOrPrefix === undefined || nameOrPrefix === null
        ? ""
        : apply(strTrim, NativeString(nameOrPrefix), []);
    if (!raw) {
      const hot = [];
      const cold = [];
      for (let i = 0; i < list.length; i++) {
        const t = list[i];
        const line = `  ${t.name}: ${t.description}`;
        if (t.cold) apply(arrPush, cold, [line]);
        else apply(arrPush, hot, [line]);
      }
      const sections = [];
      if (hot.length > 0) apply(arrPush, sections, [`Tools:\n${apply(arrJoin, hot, ["\n"])}`]);
      if (cold.length > 0) {
        apply(arrPush, sections, [`Additional (cold):\n${apply(arrJoin, cold, ["\n"])}`]);
      }
      apply(arrPush, sections, [
        'Call help("name") or help("prefix") for full TS signature and parameter docs.',
      ]);
      return apply(arrJoin, sections, ["\n\n"]);
    }
    const lowerRaw = apply(strToLowerCase, raw, []);
    let q = apply(strStartsWith, lowerRaw, ["tools."])
      ? apply(strSlice, lowerRaw, [6])
      : lowerRaw;
    if (q === "sh") q = "shell";
    let matches = apply(arrFilter, list, [
      (t) => apply(strToLowerCase, NativeString(t.name), []) === q,
    ]);
    if (matches.length === 0) {
      matches = apply(arrFilter, list, [
        (t) => apply(strStartsWith, apply(strToLowerCase, NativeString(t.name), []), [q]),
      ]);
    }
    if (matches.length === 0) {
      matches = apply(arrFilter, list, [
        (t) => apply(strIncludes, apply(strToLowerCase, NativeString(t.name), []), [q]),
      ]);
    }
    if (matches.length === 0) {
      const names = apply(arrJoin, apply(arrMap, list, [(t) => t.name]), [", "]);
      return `No tool matching ${jsonStringify(raw)}. Available: ${names}`;
    }
    return apply(arrJoin, apply(arrMap, matches, [formatToolDoc]), ["\n\n"]);
  }

  globalThis.help = helpImpl;
