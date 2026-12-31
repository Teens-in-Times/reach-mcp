// 100% CSP-safe native SVG telemetry visualizations (radial gauges, SVG stacked bar, SVG horizontal bar chart).
// Zero inline `style` attributes so strict `style-src 'self'` renders every chart proportionally.
import { el } from "./dom.js";
import { t } from "./i18n.js";
import { svgEl } from "./icons.js";
import { formatDurationMs, formatPercent } from "./state.js";

function clamp01(v) {
  const n = Number(v);
  if (!Number.isFinite(n)) return 0;
  return Math.max(0, Math.min(1, n));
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
  const rows = [
    ...outerEntries.map(([name, s]) => ({
      layer: "outer",
      name,
      calls: Number(s.calls || 0),
      errors: Number(s.errors || 0),
      avgMs: s.calls > 0 ? Math.round(Number(s.total_duration_ms || 0) / s.calls) : 0,
    })),
    ...innerEntries.map(([name, s]) => ({
      layer: "inner",
      name,
      calls: Number(s.calls || 0),
      errors: Number(s.errors || 0),
      avgMs: s.calls > 0 ? Math.round(Number(s.total_duration_ms || 0) / s.calls) : 0,
    })),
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
    const pct = Math.max(2.5, (r[key] / maxVal) * 100);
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
