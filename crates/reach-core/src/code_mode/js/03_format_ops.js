  function formatNativeToolResult(toolName, r) {
    if (!r || typeof r !== "object") return undefined;
    if (toolName === "shell") return formatShellResult(r);
    if (toolName === "read") return formatReadResult(r);
    const gMatches = toolName === "glob" ? own(r, "matches") : undefined;
    if (toolName === "glob" && isArray(gMatches)) {
      const lines = newArr();
      const showGlobMeta = gMatches.length <= 50;
      const nowSec = Math.floor(Date.now() / 1000);
      const pad2 = (n) => (n < 10 ? `0${n}` : `${n}`);
      for (let i = 0; i < gMatches.length; i++) {
        const m = own(gMatches, i);
        if (m && typeof m === "object") {
          const p = own(m, "path");
          if (p !== undefined && p !== null) {
            let line = NativeString(p);
            if (showGlobMeta) {
              const mb = own(m, "bytes");
              const mt = own(m, "mtime_unix");
              const mParts = newArr();
              if (typeof mb === "number") {
                pushNull(
                  mParts,
                  mb < 1024 ? `${mb}B` : mb < 1048576 ? `${(mb / 1024).toFixed(1)}KB` : `${(mb / 1048576).toFixed(1)}MB`,
                );
              }
              if (typeof mt === "number" && mt >= 0) {
                const days = Math.floor(mt / 86400);
                const rem = mt - days * 86400;
                const hh = Math.floor(rem / 3600);
                const mm = Math.floor((rem - hh * 3600) / 60);
                const z = days + 719468;
                const era = Math.floor(z / 146097);
                const doe = z - era * 146097;
                const yoe = Math.floor((doe - Math.floor(doe / 1460) + Math.floor(doe / 36524) - Math.floor(doe / 146096)) / 365);
                const y = yoe + era * 400;
                const doy = doe - (365 * yoe + Math.floor(yoe / 4) - Math.floor(yoe / 100));
                const mp = Math.floor((5 * doy + 2) / 153);
                const d = doy - Math.floor((153 * mp + 2) / 5) + 1;
                const mo = mp < 10 ? mp + 3 : mp - 9;
                const yr = mo <= 2 ? y + 1 : y;
                const diff = nowSec >= mt ? nowSec - mt : -1;
                const rel = diff < 0 ? "future" : diff < 60 ? `${diff}s ago` : diff < 3600 ? `${Math.floor(diff / 60)}m ago` : diff < 86400 ? `${Math.floor(diff / 3600)}h ago` : `${Math.floor(diff / 86400)}d ago`;
                pushNull(mParts, `${yr}-${pad2(mo)}-${pad2(d)} ${pad2(hh)}:${pad2(mm)}Z / ${rel}`);
              }
              if (mParts.length > 0) line += `  (${apply(arrJoin, mParts, [", "])})`;
            }
            pushNull(lines, line);
          }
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
      const gNotice = own(r, "notice");
      if (typeof gNotice === "string" && gNotice.length > 0) {
        pushNull(lines, gNotice);
      }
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
          const f = own(rFiles, i);
          const fm = own(f, "matched_by");
          const fs = own(f, "sha256");
          const fTotal = own(f, "total_lines");
          const fDelta = own(f, "line_delta");
          const fSpans = own(f, "edit_spans");
          let cal = "";
          if (typeof fTotal === "number") {
            const dStr = typeof fDelta === "number" ? `, ${fDelta >= 0 ? "+" : ""}${fDelta}` : "";
            cal += ` (total ${fTotal} lines${dStr})`;
          }
          if (isArray(fSpans) && fSpans.length > 0) {
            const spParts = newArr();
            for (let j = 0; j < fSpans.length; j++) {
              const sp = own(fSpans, j);
              if (sp && typeof sp === "object") {
                const sl = own(sp, "start_line");
                const el = own(sp, "end_line");
                const dl = own(sp, "delta");
                if (typeof sl === "number" && typeof el === "number") {
                  const ds = typeof dl === "number" ? ` (${dl >= 0 ? "+" : ""}${dl})` : "";
                  pushNull(spParts, `L${sl}-${el}${ds}`);
                }
              }
            }
            if (spParts.length > 0) cal += `: ${apply(arrJoin, spParts, [", "])}`;
          }
          pushNull(parts, `${own(f, "path")} [${own(f, "outcome")}${fm ? `/${fm}` : ""}${fs ? ` ${fs}` : ""}]${cal}`);
          const fDiff = own(f, "diff");
          if (typeof fDiff === "string" && fDiff.length > 0) pushNull(parts, fDiff);
          const fSeam = own(f, "seam_preview");
          if (typeof fSeam === "string" && fSeam.length > 0) pushNull(parts, fSeam);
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
          while (lastNonEmpty > 0 && typeof own(scLines, lastNonEmpty - 1) === "string" && apply(strTrim, own(scLines, lastNonEmpty - 1), []).length === 0) {
            lastNonEmpty--;
          }
          const trimmedLines = newArr();
          for (let i = 0; i < lastNonEmpty; i++) pushNull(trimmedLines, own(scLines, i));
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
        apply(weakMapSet, leanFormatters, [
          res,
          function () {
            return formatNativeToolResult(toolName, this);
          },
        ]);
      } catch {
        // Frozen or non-extensible object: skip tagging cleanly.
      }
    }
    return res;
  }
