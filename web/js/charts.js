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
    svgEl("rect", { class: "obs-ratio-track", x: "0", y: "0", width: "100", height: "7", rx: "3.5" }),
  ];
  if (Number(w) > 0) {
    nodes.push(
      svgEl("rect", {
        class: `obs-ratio-fill ${tone}`,
        x: "0",
        y: "0",
        width: String(Math.max(2, Number(w))),
        height: "7",
        rx: "3.5",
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
        rx: "1.2",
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
    svgEl("rect", { class: "obs-dual-track", x: "0", y: "1", width: "100", height: "4", rx: "2" }),
    Number(wA) > 0
      ? svgEl("rect", { class: "obs-dual-a", x: "0", y: "1", width: String(Math.max(1.5, Number(wA))), height: "4", rx: "2" })
      : null,
    svgEl("rect", { class: "obs-dual-track", x: "0", y: "7", width: "100", height: "4", rx: "2" }),
    Number(wB) > 0
      ? svgEl("rect", { class: `obs-dual-b ${bTone}`, x: "0", y: "7", width: String(Math.max(1.5, Number(wB))), height: "4", rx: "2" })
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

  const W = 540;
  const H = 152;
  const left = 36;
  const right = W - 12;
  const top = 22;
  const bottom = 128;
  const plotW = right - left;
  const plotH = bottom - top;

  const defs = svgEl(
    "defs",
    {},
    svgEl(
      "linearGradient",
      { id: "obs-trend-grad", x1: "0", y1: "0", x2: "0", y2: "1" },
      svgEl("stop", { offset: "0%", "stop-color": "var(--accent)", "stop-opacity": "0.22" }),
      svgEl("stop", { offset: "100%", "stop-color": "var(--accent)", "stop-opacity": "0.01" }),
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
  const maxSecondary = isTokensMode ? Math.max(1, ...secondaryVals) : 1;

  const xFor = (idx) => {
    if (pts.length === 1) return left + plotW / 2;
    return left + (idx / (pts.length - 1)) * plotW;
  };
  const yPrimary = (v) => bottom - (Math.min(maxPrimary, v) / maxPrimary) * plotH;
  const ySecondary = (v) => bottom - (Math.min(maxSecondary, v) / maxSecondary) * plotH;

  const coords = pts.map((_, i) => [xFor(i), yPrimary(primaryVals[i])]);
  const secCoords = pts.map((_, i) => [xFor(i), ySecondary(secondaryVals[i])]);

  let lineD = "";
  let areaD = "";
  if (coords.length === 1) {
    const [cx, cy] = coords[0];
    const x0 = Math.max(left, cx - 28).toFixed(1);
    const x1 = Math.min(right, cx + 28).toFixed(1);
    const yStr = cy.toFixed(1);
    lineD = `M ${x0} ${yStr} L ${x1} ${yStr}`;
    areaD = `M ${x0} ${bottom} L ${x0} ${yStr} L ${x1} ${yStr} L ${x1} ${bottom} Z`;
  } else {
    lineD = coords.map(([x, y], i) => `${i === 0 ? "M" : "L"} ${x.toFixed(1)} ${y.toFixed(1)}`).join(" ");
    const firstX = coords[0][0].toFixed(1);
    const lastX = coords[coords.length - 1][0].toFixed(1);
    areaD = `${lineD} L ${lastX} ${bottom} L ${firstX} ${bottom} Z`;
  }

  const secD =
    secCoords.length === 1
      ? `M ${Math.max(left, secCoords[0][0] - 28).toFixed(1)} ${secCoords[0][1].toFixed(1)} L ${Math.min(right, secCoords[0][0] + 28).toFixed(1)} ${secCoords[0][1].toFixed(1)}`
      : secCoords.map(([x, y], i) => `${i === 0 ? "M" : "L"} ${x.toFixed(1)} ${y.toFixed(1)}`).join(" ");

  const yLabels = [
    svgEl("text", { class: "obs-axis-txt", x: String(left - 5), y: String(top + 4), "text-anchor": "end" }, formatCompactCount(maxPrimary)),
    svgEl("text", { class: "obs-axis-txt", x: String(left - 5), y: String(bottom), "text-anchor": "end" }, "0"),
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
        y: String(bottom + 15),
        "text-anchor": idx === 0 && pts.length > 1 ? "start" : idx === pts.length - 1 && pts.length > 1 ? "end" : "middle",
      },
      String(pts[idx]?.label || ""),
    ),
  );

  // Release vertical dashed lines (`▲ v0.5.0`) with 3-track interval collision avoidance
  const markerNodes = [];
  const trackYs = [3, top + 2, top + 18];
  const trackIntervals = [[], [], []];
  const visibleMarkers = markers.slice(-3);
  for (let mkIdx = 0; mkIdx < visibleMarkers.length; mkIdx++) {
    const mk = visibleMarkers[mkIdx] || {};
    const rawBucket = Number(mk.bucket_index);
    const safeBucket = Number.isFinite(rawBucket) ? Math.trunc(rawBucket) : 0;
    const bIdx = Math.max(0, Math.min(pts.length - 1, safeBucket));
    const mx = xFor(bIdx);
    const labelText = `\u25B2 v${String(mk.reach_version || "").replace(/^v/, "")}`;
    const tagW = Math.max(44, labelText.length * 5.8 + 8);
    const clampedTagX = Math.max(left, Math.min(right - tagW, mx - tagW / 2));
    const xLo = clampedTagX - 3;
    const xHi = clampedTagX + tagW + 3;
    let chosenTrack = trackIntervals.findIndex((intervals) =>
      intervals.every(([lo, hi]) => xHi < lo || xLo > hi),
    );
    if (chosenTrack < 0) chosenTrack = mkIdx % trackYs.length;
    trackIntervals[chosenTrack].push([clampedTagX, clampedTagX + tagW]);
    const tagY = trackYs[chosenTrack];
    markerNodes.push(
      svgEl("line", {
        class: "obs-release-line",
        x1: mx.toFixed(1),
        y1: String(top - 2),
        x2: mx.toFixed(1),
        y2: String(bottom),
      }),
      svgEl("rect", {
        class: "obs-release-tag-bg",
        x: clampedTagX.toFixed(1),
        y: String(tagY),
        width: tagW.toFixed(1),
        height: "14",
        rx: "2.5",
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
          { class: "obs-pt-primary", cx: x.toFixed(1), cy: y.toFixed(1), r: "2.4" },
          svgEl(
            "title",
            {},
            `${pts[i]?.bucket_key || ""}: ${isTokensMode ? `${primaryVals[i]} tok · ${secondaryVals[i].toFixed(2)} ops/cell` : `${primaryVals[i]} calls · ${formatPercent(secondaryVals[i])} err`}`,
          ),
        ),
      )
    : [];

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
      svgEl("rect", { class: "bar-svg-track", x: "0", y: "0", width: "100", height: "10", rx: "5" }),
      svgEl("rect", { class: `bar-svg-fill ${r.layer}`, x: "0", y: "0", width: pct.toFixed(1), height: "10", rx: "5" }),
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
