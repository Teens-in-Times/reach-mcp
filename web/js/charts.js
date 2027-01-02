// 100% CSP-safe native SVG telemetry visualizations (trend area chart with release vertical markers,
// inline ratio/heatmap strips, dual A-vs-B comparison bars, radial gauges, and stacked bars).
import { el } from "./dom.js";
import { t } from "./i18n.js";
import { svgEl } from "./icons.js";
import { formatDurationMs, formatPercent } from "./state.js";

function clamp01(v) {
  const n = Number(v);
  if (!Number.isFinite(n)) return 0;
  return Math.max(0, Math.min(1, n));
}

function finitePos(v) {
  const n = Number(v);
  return Number.isFinite(n) && n > 0 ? n : 0;
}

export function formatCompactCount(v) {
  const n = finitePos(v);
  if (n >= 1_000_000_000_000) return `${(n / 1_000_000_000_000).toFixed(2)}T`;
  if (n >= 1_000_000_000) return `${(n / 1_000_000_000).toFixed(2)}B`;
  if (n >= 1_000_000) return `${(n / 1_000_000).toFixed(2)}M`;
  if (n >= 10_000) return `${(n / 1_000).toFixed(1)}k`;
  return String(Math.round(n));
}

export function buildInlineRatioBar(ratio, tone = "accent", secondaryErrorRatio = 0) {
  const w = (clamp01(ratio) * 100).toFixed(1);
  const errW = (clamp01(secondaryErrorRatio) * 100).toFixed(1);
  const nodes = [
    svgEl("rect", { class: "obs-ratio-track", x: "0", y: "0", width: "100", height: "7", rx: "1.5" }),
  ];
  if (Number(w) > 0) {
    nodes.push(
      svgEl("rect", {
        class: `obs-ratio-fill ${tone}`,
        x: "0",
        y: "0",
        width: String(Math.max(2, Number(w))),
        height: "7",
        rx: "1.5",
      }),
    );
  }
  if (Number(errW) > 0) {
    nodes.push(
      svgEl("rect", {
        class: "obs-ratio-fill err",
        x: "0",
        y: "4.5",
        width: String(Math.max(2, Number(errW))),
        height: "2.5",
        rx: "1",
      }),
    );
  }
  return svgEl(
    "svg",
    { class: "obs-ratio-svg", viewBox: "0 0 100 7", preserveAspectRatio: "none", "aria-hidden": "true" },
    ...nodes,
  );
}

export function buildDualCompareBar(valA, valB, maxScale, bTone = "neutral") {
  const denom = Math.max(1e-6, finitePos(maxScale));
  const wA = Math.min(100, (finitePos(valA) / denom) * 100).toFixed(1);
  const wB = Math.min(100, (finitePos(valB) / denom) * 100).toFixed(1);
  return svgEl(
    "svg",
    { class: "obs-dual-svg", viewBox: "0 0 100 12", preserveAspectRatio: "none", "aria-hidden": "true" },
    svgEl("rect", { class: "obs-dual-track", x: "0", y: "1", width: "100", height: "4", rx: "1.5" }),
    Number(wA) > 0
      ? svgEl("rect", { class: "obs-dual-a", x: "0", y: "1", width: String(Math.max(1.5, Number(wA))), height: "4", rx: "1.5" })
      : null,
    svgEl("rect", { class: "obs-dual-track", x: "0", y: "7", width: "100", height: "4", rx: "1.5" }),
    Number(wB) > 0
      ? svgEl("rect", { class: `obs-dual-b ${bTone}`, x: "0", y: "7", width: String(Math.max(1.5, Number(wB))), height: "4", rx: "1.5" })
      : null,
  );
}

export function buildTrendAreaChart(series, releaseMarkers, mode = "calls_err", onChangeMode) {
  const pts = Array.isArray(series) ? series : [];
  const markers = Array.isArray(releaseMarkers) ? releaseMarkers : [];
  const isTokensMode = mode === "tokens_ops";

  const modeToggle = el(
    "div",
    "seg-bar",
    ...[
      { id: "calls_err", label: t("调用量 & 错误率") },
      { id: "tokens_ops", label: t("节省 Token & Ops/Cell") },
    ].map((opt) =>
      el(
        "button",
        {
          type: "button",
          class: "seg-btn",
          "aria-pressed": String(mode === opt.id),
          onClick: () => onChangeMode?.(opt.id),
        },
        opt.label,
      ),
    ),
  );

  const legend = el(
    "div",
    "obs-chart-legend",
    el(
      "span",
      "obs-legend-item",
      el("span", "obs-legend-swatch"),
      isTokensMode ? t("省下 Token") : t("调用量"),
    ),
    el(
      "span",
      "obs-legend-item",
      el("span", isTokensMode ? "obs-legend-swatch secondary-ops" : "obs-legend-swatch secondary-err"),
      isTokensMode ? "Ops/Cell" : t("错误率"),
    ),
  );

  const head = el(
    "div",
    "obs-chart-head",
    el("div", "obs-cmd-group", el("span", "obs-hero-tag", "TREND · RELEASE MARKERS"), legend),
    modeToggle,
  );

  const W = 560;
  const H = 178;
  const left = 40;
  const right = W - 40;
  const top = 38;
  const bottom = 150;
  const plotW = right - left;
  const plotH = bottom - top;

  const defs = svgEl(
    "defs",
    {},
    svgEl(
      "linearGradient",
      { id: "obs-trend-grad", x1: "0", y1: "0", x2: "0", y2: "1" },
      svgEl("stop", { offset: "0%", class: "obs-grad-start" }),
      svgEl("stop", { offset: "100%", class: "obs-grad-end" }),
    ),
  );

  const gridLines = [0, 0.5, 1].map((frac) => {
    const y = (top + plotH * frac).toFixed(1);
    return svgEl("line", { class: "obs-grid-line", x1: String(left), y1: y, x2: String(right), y2: y });
  });
  const baseLine = svgEl("line", {
    class: "obs-axis-line",
    x1: String(left),
    y1: String(bottom),
    x2: String(right),
    y2: String(bottom),
  });

  if (pts.length === 0) {
    const emptySvg = svgEl(
      "svg",
      { class: "obs-trend-svg", viewBox: `0 0 ${W} ${H}`, role: "img", "aria-label": t("遥测趋势面积图") },
      defs,
      ...gridLines,
      baseLine,
      svgEl(
        "text",
        { class: "obs-empty-txt", x: String((left + right) / 2), y: String((top + bottom) / 2 + 4), "text-anchor": "middle" },
        t("等待本地 SQLite 遥测采样点"),
      ),
    );
    return el("div", "obs-chart-pane", head, emptySvg);
  }

  const primaryVals = pts.map((p) => (isTokensMode ? finitePos(p.tokens_saved) : finitePos(p.calls)));
  const secondaryVals = pts.map((p) => (isTokensMode ? finitePos(p.avg_ops_per_cell) : clamp01(p.error_rate)));
  const maxPrimary = Math.max(1, ...primaryVals);
  const maxErrRaw = Math.max(0, ...secondaryVals);
  const maxSecondary = isTokensMode
    ? Math.max(1, Math.ceil(maxErrRaw * 2) / 2)
    : Math.min(1, Math.max(0.2, Math.ceil(maxErrRaw * 10) / 10));

  const xFor = (idx) => {
    if (pts.length === 1) return left + plotW / 2;
    return left + (idx / (pts.length - 1)) * plotW;
  };
  const yPrimary = (v) => bottom - (Math.min(maxPrimary, v) / maxPrimary) * plotH;
  const ySecondary = (v) => bottom - (Math.min(maxSecondary, v) / maxSecondary) * plotH;

  const coords = pts.map((_, i) => [xFor(i), yPrimary(primaryVals[i])]);
  const secCoords = pts.map((_, i) => [xFor(i), ySecondary(secondaryVals[i])]);

  // Fritsch-Carlson monotone cubic Hermite interpolation (shape-preserving, zero stair-step distortion, never overshoots)
  const buildSmoothPath = (arr) => {
    const n = arr.length;
    if (n <= 2) {
      return arr.map(([x, y], i) => `${i === 0 ? "M" : "L"} ${x.toFixed(1)} ${y.toFixed(1)}`).join(" ");
    }
    const dx = [];
    const dy = [];
    const slopes = [];
    for (let i = 0; i < n - 1; i++) {
      const dxi = Math.max(1e-6, arr[i + 1][0] - arr[i][0]);
      const dyi = arr[i + 1][1] - arr[i][1];
      dx.push(dxi);
      dy.push(dyi);
      slopes.push(dyi / dxi);
    }
    const tangents = new Array(n).fill(0);
    tangents[0] = slopes[0];
    tangents[n - 1] = slopes[n - 2];
    for (let i = 1; i < n - 1; i++) {
      if (slopes[i - 1] * slopes[i] <= 0) {
        tangents[i] = 0;
      } else {
        const w1 = 2 * dx[i] + dx[i - 1];
        const w2 = dx[i] + 2 * dx[i - 1];
        tangents[i] = (w1 + w2) / (w1 / slopes[i - 1] + w2 / slopes[i]);
      }
    }
    for (let i = 0; i < n - 1; i++) {
      if (Math.abs(slopes[i]) < 1e-9) {
        tangents[i] = 0;
        tangents[i + 1] = 0;
      } else {
        const a = tangents[i] / slopes[i];
        const b = tangents[i + 1] / slopes[i];
        const mag = Math.hypot(a, b);
        if (mag > 3) {
          const scale = 3 / mag;
          tangents[i] = scale * a * slopes[i];
          tangents[i + 1] = scale * b * slopes[i];
        }
      }
    }
    const parts = [`M ${arr[0][0].toFixed(1)} ${arr[0][1].toFixed(1)}`];
    for (let i = 0; i < n - 1; i++) {
      const [x0, y0] = arr[i];
      const [x1, y1] = arr[i + 1];
      const h = dx[i] / 3;
      const cx1 = x0 + h;
      const cy1 = Math.max(top, Math.min(bottom, y0 + tangents[i] * h));
      const cx2 = x1 - h;
      const cy2 = Math.max(top, Math.min(bottom, y1 - tangents[i + 1] * h));
      parts.push(`C ${cx1.toFixed(1)} ${cy1.toFixed(1)}, ${cx2.toFixed(1)} ${cy2.toFixed(1)}, ${x1.toFixed(1)} ${y1.toFixed(1)}`);
    }
    return parts.join(" ");
  };

  let lineD = "";
  let areaD = "";
  if (coords.length === 1) {
    const [cx, cy] = coords[0];
    const x0 = Math.max(left, cx - 32).toFixed(1);
    const x1 = Math.min(right, cx + 32).toFixed(1);
    const yStr = cy.toFixed(1);
    lineD = `M ${x0} ${yStr} L ${x1} ${yStr}`;
    areaD = `M ${x0} ${bottom} L ${x0} ${yStr} L ${x1} ${yStr} L ${x1} ${bottom} Z`;
  } else {
    lineD = buildSmoothPath(coords);
    const firstX = coords[0][0].toFixed(1);
    const lastX = coords[coords.length - 1][0].toFixed(1);
    areaD = `${lineD} L ${lastX} ${bottom} L ${firstX} ${bottom} Z`;
  }

  const secD =
    secCoords.length === 1
      ? `M ${Math.max(left, secCoords[0][0] - 32).toFixed(1)} ${secCoords[0][1].toFixed(1)} L ${Math.min(right, secCoords[0][0] + 32).toFixed(1)} ${secCoords[0][1].toFixed(1)}`
      : buildSmoothPath(secCoords);

  const fmtSecAxis = (v) => (isTokensMode ? (v === 0 ? "0" : v.toFixed(1)) : `${Math.round(v * 100)}%`);
  const yLabels = [
    svgEl("text", { class: "obs-axis-txt", x: String(left - 6), y: String(top + 4), "text-anchor": "end" }, formatCompactCount(maxPrimary)),
    svgEl("text", { class: "obs-axis-txt", x: String(left - 6), y: String((top + bottom) / 2 + 3), "text-anchor": "end" }, formatCompactCount(Math.round(maxPrimary / 2))),
    svgEl("text", { class: "obs-axis-txt", x: String(left - 6), y: String(bottom), "text-anchor": "end" }, "0"),
    svgEl("text", { class: "obs-axis-txt-right", x: String(right + 6), y: String(top + 4), "text-anchor": "start" }, fmtSecAxis(maxSecondary)),
    svgEl("text", { class: "obs-axis-txt-right", x: String(right + 6), y: String((top + bottom) / 2 + 3), "text-anchor": "start" }, fmtSecAxis(maxSecondary / 2)),
    svgEl("text", { class: "obs-axis-txt-right", x: String(right + 6), y: String(bottom), "text-anchor": "start" }, fmtSecAxis(0)),
  ];

  const xLabelIndices = pts.length <= 6
    ? pts.map((_, i) => i)
    : [0, Math.floor((pts.length - 1) / 2), pts.length - 1];
  const xLabels = [...new Set(xLabelIndices)].map((idx) =>
    svgEl(
      "text",
      {
        class: "obs-axis-txt",
        x: xFor(idx).toFixed(1),
        y: String(bottom + 17),
        "text-anchor": idx === 0 && pts.length > 1 ? "start" : idx === pts.length - 1 && pts.length > 1 ? "end" : "middle",
      },
      String(pts[idx]?.label || ""),
    ),
  );

  // Release vertical dashed lines (`▲ v0.5.0`) with 2-track collision avoidance above plot top
  const markerNodes = [];
  const trackYs = [3, 20];
  const trackIntervals = [[], []];
  const visibleMarkers = markers.slice(-3);
  for (let mkIdx = visibleMarkers.length - 1; mkIdx >= 0; mkIdx--) {
    const mk = visibleMarkers[mkIdx] || {};
    const rawBucket = Number(mk.bucket_index);
    const safeBucket = Number.isFinite(rawBucket) ? Math.trunc(rawBucket) : 0;
    const bIdx = Math.max(0, Math.min(pts.length - 1, safeBucket));
    const mx = xFor(bIdx);
    const labelText = `\u25B2 v${String(mk.reach_version || "").replace(/^v/, "")}`;
    const tagW = Math.max(46, labelText.length * 5.9 + 10);
    const clampedTagX = Math.max(left + 6, Math.min(right - tagW - 2, mx - tagW / 2));
    const xLo = clampedTagX - 3;
    const xHi = clampedTagX + tagW + 3;
    const chosenTrack = trackIntervals.findIndex((intervals) =>
      intervals.every(([lo, hi]) => xHi < lo || xLo > hi),
    );
    markerNodes.push(
      svgEl("line", {
        class: "obs-release-line",
        x1: mx.toFixed(1),
        y1: String(top - 2),
        x2: mx.toFixed(1),
        y2: String(bottom),
      }),
    );
    if (chosenTrack < 0) continue;
    trackIntervals[chosenTrack].push([clampedTagX, clampedTagX + tagW]);
    const tagY = trackYs[chosenTrack];
    markerNodes.push(
      svgEl("rect", {
        class: "obs-release-tag-bg",
        x: clampedTagX.toFixed(1),
        y: String(tagY),
        width: tagW.toFixed(1),
        height: "14",
        rx: "3",
      }),
      svgEl(
        "text",
        {
          class: "obs-release-tag-txt",
          x: (clampedTagX + tagW / 2).toFixed(1),
          y: String(tagY + 10),
          "text-anchor": "middle",
        },
        labelText,
      ),
    );
  }

  const pointDots = coords.length <= 24
    ? coords.map(([x, y], i) =>
        svgEl(
          "circle",
          { class: "obs-pt-primary", cx: x.toFixed(1), cy: y.toFixed(1), r: "2.5" },
          svgEl(
            "title",
            {},
            `${pts[i]?.bucket_key || ""}: ${isTokensMode ? `${primaryVals[i]} tok · ${secondaryVals[i].toFixed(2)} ops/cell` : `${primaryVals[i]} calls · ${formatPercent(secondaryVals[i])} err`}`,
          ),
        ),
      )
    : [];

  // Native SVG interactive hover crosshair & floating tooltip (zero inline style, 100% CSP safe)
  const crosshair = svgEl("line", {
    class: "obs-crosshair",
    x1: String(left),
    y1: String(top - 2),
    x2: String(left),
    y2: String(bottom),
  });
  const hoverHalo = svgEl("circle", { class: "obs-hover-halo", cx: String(left), cy: String(bottom), r: "8" });
  const hoverDot = svgEl("circle", { class: "obs-hover-dot", cx: String(left), cy: String(bottom), r: "3.6" });
  const ttH = 48;
  const ttTitle = svgEl("text", { class: "obs-tooltip-title", x: "9", y: "14" }, "");
  const ttVal = svgEl("text", { class: "obs-tooltip-val", x: "9", y: "29" }, "");
  const ttSub = svgEl("text", { class: "obs-tooltip-sub", x: "9", y: "42" }, "");
  const tooltipBg = svgEl("rect", { class: "obs-tooltip-bg", x: "0", y: "0", width: "120", height: String(ttH), rx: "4" });
  const tooltipGroup = svgEl(
    "g",
    { class: "obs-svg-tooltip", transform: `translate(${left} ${top + 4})` },
    tooltipBg,
    ttTitle,
    ttVal,
    ttSub,
  );

  const measureTextW = (s, pxPerChar) => {
    let w = 0;
    for (const ch of String(s || "")) w += ch.charCodeAt(0) > 127 ? pxPerChar * 1.65 : pxPerChar;
    return w;
  };

  const showPoint = (idx) => {
    const [cx, cy] = coords[idx];
    const xStr = cx.toFixed(1);
    const yStr = cy.toFixed(1);
    crosshair.setAttribute("x1", xStr);
    crosshair.setAttribute("x2", xStr);
    crosshair.setAttribute("class", "obs-crosshair is-active");
    hoverHalo.setAttribute("cx", xStr);
    hoverHalo.setAttribute("cy", yStr);
    hoverHalo.setAttribute("class", "obs-hover-halo is-active");
    hoverDot.setAttribute("cx", xStr);
    hoverDot.setAttribute("cy", yStr);
    hoverDot.setAttribute("class", "obs-hover-dot is-active");
    const bucketLabel = String(pts[idx]?.label || pts[idx]?.bucket_key || "");
    const valLabel = isTokensMode
      ? t("{n} tok", { n: formatCompactCount(primaryVals[idx]) })
      : t("{n} 次调用", { n: formatCompactCount(primaryVals[idx]) });
    const subLabel = isTokensMode
      ? t("{n} ops/cell", { n: secondaryVals[idx].toFixed(2) })
      : `${t("错误率")} ${formatPercent(secondaryVals[idx])}`;
    ttTitle.textContent = bucketLabel;
    ttVal.textContent = valLabel;
    ttSub.textContent = subLabel;
    const maxW = Math.max(
      measureTextW(bucketLabel, 6.2),
      measureTextW(valLabel, 7.1),
      measureTextW(subLabel, 6.2),
    );
    const ttW = Math.max(108, Math.min(208, Math.ceil(maxW + 22)));
    tooltipBg.setAttribute("width", String(ttW));
    const flipLeft = cx + ttW + 14 > right;
    const tx = Math.max(left + 2, Math.min(right - ttW - 2, flipLeft ? cx - ttW - 10 : cx + 10));
    const ty = Math.max(top + 4, Math.min(bottom - ttH - 2, cy - ttH / 2));
    tooltipGroup.setAttribute("transform", `translate(${tx.toFixed(1)} ${ty.toFixed(1)})`);
    tooltipGroup.setAttribute("class", "obs-svg-tooltip is-active");
  };
  const hidePoint = () => {
    crosshair.setAttribute("class", "obs-crosshair");
    hoverHalo.setAttribute("class", "obs-hover-halo");
    hoverDot.setAttribute("class", "obs-hover-dot");
    tooltipGroup.setAttribute("class", "obs-svg-tooltip");
  };

  const hitBands = coords.map(([cx], i) => {
    const prevX = i === 0 ? left : (coords[i - 1][0] + cx) / 2;
    const nextX = i === coords.length - 1 ? right : (cx + coords[i + 1][0]) / 2;
    const bandW = Math.max(8, nextX - prevX);
    const bandX = Math.max(left, Math.min(right - bandW, prevX));
    const band = svgEl("rect", {
      class: "obs-hit-band",
      x: bandX.toFixed(1),
      y: String(top - 4),
      width: bandW.toFixed(1),
      height: String(plotH + 8),
      tabindex: "0",
      "aria-label": `${pts[i]?.label || pts[i]?.bucket_key || ""}: ${isTokensMode ? t("{n} tok", { n: formatCompactCount(primaryVals[i]) }) : t("{n} 次调用", { n: formatCompactCount(primaryVals[i]) })}`,
    });
    band.addEventListener?.("mouseenter", () => showPoint(i));
    band.addEventListener?.("focus", () => showPoint(i));
    band.addEventListener?.("mouseleave", hidePoint);
    band.addEventListener?.("blur", hidePoint);
    return band;
  });

  const svg = svgEl(
    "svg",
    { class: "obs-trend-svg", viewBox: `0 0 ${W} ${H}`, role: "img", "aria-label": t("遥测趋势面积图") },
    defs,
    ...gridLines,
    baseLine,
    svgEl("path", { class: "obs-area-fill", d: areaD }),
    svgEl("path", { class: isTokensMode ? "obs-line-ops" : "obs-line-err", d: secD }),
    svgEl("path", { class: "obs-line-primary", d: lineD }),
    ...markerNodes,
    ...pointDots,
    crosshair,
    hoverHalo,
    hoverDot,
    ...hitBands,
    tooltipGroup,
    ...yLabels,
    ...xLabels,
  );

  return el("div", "obs-chart-pane", head, svg);
}

function radialGauge({ title, subtitle, ratio, tone = "accent", hasData = true }) {
  const r = 25;
  const circ = 2 * Math.PI * r;
  const pct = hasData ? clamp01(ratio) : 0;
  const offset = circ * (1 - pct);
  const label = hasData ? formatPercent(pct) : "--";

  const svg = svgEl(
    "svg",
    { class: "gauge-svg", viewBox: "0 0 68 68", role: "img", "aria-label": `${title} ${label}` },
    svgEl("circle", { class: "gauge-track", cx: "34", cy: "34", r: String(r) }),
    svgEl("circle", {
      class: `gauge-fill ${tone}`,
      cx: "34",
      cy: "34",
      r: String(r),
      "stroke-dasharray": circ.toFixed(2),
      "stroke-dashoffset": offset.toFixed(2),
      transform: "rotate(-90 34 34)",
    }),
    svgEl(
      "text",
      { class: "gauge-val", x: "34", y: "38", "text-anchor": "middle" },
      label,
    ),
  );

  return el(
    "div",
    "gauge-card",
    svg,
    el("div", "gauge-meta", el("strong", {}, title), el("span", {}, subtitle)),
  );
}

export function buildGaugesRow(m, totalCalls, cellsTotal, occTotal) {
  const cm = m.code_mode || {};
  const erg = m.ergonomics || {};
  const successRate = Number(m.overall_success_rate);
  const successTone = !totalCalls ? "accent" : successRate >= 0.95 ? "ok" : successRate >= 0.8 ? "warn" : "err";
  const completedRatio = cellsTotal > 0 ? Number(cm.cells_completed || 0) / cellsTotal : 0;

  return el(
    "div",
    "gauge-grid",
    radialGauge({
      title: t("整体调用成功率"),
      subtitle: totalCalls > 0 ? t("共 {n} 次调用", { n: totalCalls }) : t("等待调用数据"),
      ratio: successRate,
      tone: successTone,
      hasData: totalCalls > 0,
    }),
    radialGauge({
      title: t("OCC 缓存命中率"),
      subtitle: occTotal > 0 ? t("命中 {hits} / {total}", { hits: Number(erg.occ_cache_hits || 0), total: occTotal }) : t("暂无 OCC 样本"),
      ratio: Number(m.occ_hit_rate),
      tone: "accent",
      hasData: occTotal > 0,
    }),
    radialGauge({
      title: t("Cell 完成率"),
      subtitle: cellsTotal > 0 ? t("完成 {done} / {total}", { done: Number(cm.cells_completed || 0), total: cellsTotal }) : t("暂无 Cell 执行"),
      ratio: completedRatio,
      tone: "cyan",
      hasData: cellsTotal > 0,
    }),
  );
}

export function buildCellStackedBar(cm) {
  const completed = Math.max(0, Number(cm.cells_completed || 0));
  const yielded = Math.max(0, Number(cm.cells_yielded || 0));
  const failed = Math.max(0, Number(cm.cells_failed || 0));
  const cancelled = Math.max(0, Number(cm.cells_cancelled || 0));
  const sum = completed + yielded + failed + cancelled;

  const rects = [svgEl("rect", { class: "stacked-track", x: "0", y: "0", width: "100", height: "12" })];
  if (sum > 0) {
    let cursor = 0;
    const segs = [
      ["ok", completed, t("完成")],
      ["warn", yielded, "Yielded"],
      ["err", failed, t("失败")],
      ["muted", cancelled, t("取消", undefined, "Cancelled")],
    ];
    for (const [cls, count, label] of segs) {
      if (count <= 0) continue;
      const w = (count / sum) * 100;
      const pctLabel = w.toFixed(1);
      rects.push(
        svgEl(
          "rect",
          { class: `stacked-seg ${cls}`, x: cursor.toFixed(2), y: "0", width: w.toFixed(2), height: "12" },
          svgEl("title", {}, `${label}: ${count} (${pctLabel}%)`),
        ),
      );
      cursor += w;
    }
  }
  return svgEl("svg", { class: "stacked-svg", viewBox: "0 0 100 12", preserveAspectRatio: "none", "aria-hidden": "true" }, ...rects);
}

export function buildToolsBarChart(outerEntries, innerEntries, metric = "calls", onChangeMetric) {
  const toSafeRow = (layer, name, s) => {
    const calls = Math.round(finitePos(s?.calls));
    const errors = Math.round(finitePos(s?.errors));
    const avgMs = calls > 0 ? Math.round(finitePos(s?.total_duration_ms) / calls) : 0;
    return { layer, name, calls, errors, avgMs };
  };
  const rows = [
    ...outerEntries.map(([name, s]) => toSafeRow("outer", name, s)),
    ...innerEntries.map(([name, s]) => toSafeRow("inner", name, s)),
  ];

  const modeBar = el(
    "div",
    "seg-bar",
    ...[
      { id: "calls", label: t("按调用次数") },
      { id: "avg_ms", label: t("按平均耗时") },
    ].map((opt) =>
      el(
        "button",
        {
          type: "button",
          class: "seg-btn",
          "aria-pressed": String(metric === opt.id),
          onClick: () => onChangeMetric?.(opt.id),
        },
        opt.label,
      ),
    ),
  );

  const head = el(
    "div",
    "metrics-card-head",
    el("div", "metrics-card-title", t("Top 工具与原语分布")),
    modeBar,
  );

  if (rows.length === 0) {
    return el("div", "metrics-card", head, el("div", "muted small", t("暂无工具调用分布数据。")));
  }

  const key = metric === "avg_ms" ? "avgMs" : "calls";
  const top = [...rows].sort((a, b) => b[key] - a[key]).slice(0, 10);
  const maxVal = Math.max(1, ...top.map((r) => r[key]));

  const list = el("div", "bar-chart");
  for (const r of top) {
    const rawPct = (finitePos(r[key]) / maxVal) * 100;
    const pct = Number.isFinite(rawPct) ? Math.max(2.5, Math.min(100, rawPct)) : 2.5;
    const valText = metric === "avg_ms"
      ? t("{dur} · {n} 次", { dur: formatDurationMs(r.avgMs), n: r.calls })
      : r.errors > 0
        ? t("{n} 次 ({e} 错)", { n: r.calls, e: r.errors })
        : t("{n} 次", { n: r.calls });
    const dotTone = r.layer === "outer" ? "dot ok" : "dot accent";
    const barSvg = svgEl(
      "svg",
      { class: "bar-svg", viewBox: "0 0 100 10", preserveAspectRatio: "none", "aria-hidden": "true" },
      svgEl("rect", { class: "bar-svg-track", x: "0", y: "0", width: "100", height: "10", rx: "1.5" }),
      svgEl("rect", { class: `bar-svg-fill ${r.layer}`, x: "0", y: "0", width: pct.toFixed(1), height: "10", rx: "1.5" }),
    );
    list.append(
      el(
        "div",
        "bar-row",
        el("div", "bar-label", el("span", dotTone), el("code", {}, r.name)),
        barSvg,
        el("div", "bar-val", valText),
      ),
    );
  }

  return el("div", "metrics-card", head, list);
}
