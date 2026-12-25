// Pure native SVG telemetry visualizations (radial gauges, stacked bar, top-tools bar chart).
import { el } from "./dom.js";
import { svgEl } from "./icons.js";
import { formatDurationMs, formatPercent } from "./state.js";

function clamp01(v) {
  const n = Number(v);
  if (!Number.isFinite(n)) return 0;
  return Math.max(0, Math.min(1, n));
}

function radialGauge({ title, subtitle, ratio, tone = "accent", hasData = true }) {
  const r = 24;
  const circ = 2 * Math.PI * r;
  const pct = hasData ? clamp01(ratio) : 0;
  const offset = circ * (1 - pct);
  const label = hasData ? formatPercent(pct) : "--";

  const svg = svgEl(
    "svg",
    { class: "gauge-svg", viewBox: "0 0 64 64", role: "img", "aria-label": `${title} ${label}` },
    svgEl("circle", { class: "gauge-track", cx: "32", cy: "32", r: String(r) }),
    svgEl("circle", {
      class: `gauge-fill ${tone}`,
      cx: "32",
      cy: "32",
      r: String(r),
      "stroke-dasharray": circ.toFixed(2),
      "stroke-dashoffset": offset.toFixed(2),
      transform: "rotate(-90 32 32)",
    }),
    svgEl(
      "text",
      { class: "gauge-val", x: "32", y: "36", "text-anchor": "middle" },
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
      title: "整体调用成功率",
      subtitle: totalCalls > 0 ? `共 ${totalCalls} 次调用` : "等待调用数据",
      ratio: successRate,
      tone: successTone,
      hasData: totalCalls > 0,
    }),
    radialGauge({
      title: "OCC 缓存命中率",
      subtitle: occTotal > 0 ? `命中 ${Number(erg.occ_cache_hits || 0)} / ${occTotal}` : "暂无 OCC 样本",
      ratio: Number(m.occ_hit_rate),
      tone: "accent",
      hasData: occTotal > 0,
    }),
    radialGauge({
      title: "Cell 完成率",
      subtitle: cellsTotal > 0 ? `完成 ${Number(cm.cells_completed || 0)} / ${cellsTotal}` : "暂无 Cell 执行",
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

  const bar = el("div", "stacked-bar");
  if (sum > 0) {
    const segs = [
      ["ok", completed, "完成"],
      ["warn", yielded, "Yielded"],
      ["err", failed, "失败"],
      ["muted", cancelled, "取消"],
    ];
    for (const [cls, count, label] of segs) {
      if (count <= 0) continue;
      const pct = ((count / sum) * 100).toFixed(1);
      bar.append(el("div", { class: `stacked-seg ${cls}`, style: `width:${pct}%`, title: `${label}: ${count} (${pct}%)` }));
    }
  }
  return bar;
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
      { id: "calls", label: "按调用次数" },
      { id: "avg_ms", label: "按平均耗时" },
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
    el("div", "metrics-card-title", "Top 工具与原语分布"),
    modeBar,
  );

  if (rows.length === 0) {
    return el("div", "metrics-card", head, el("div", "muted small", "暂无工具调用分布数据。"));
  }

  const key = metric === "avg_ms" ? "avgMs" : "calls";
  const top = [...rows].sort((a, b) => b[key] - a[key]).slice(0, 10);
  const maxVal = Math.max(1, ...top.map((r) => r[key]));

  const list = el("div", "bar-chart");
  for (const r of top) {
    const pct = Math.max(3, Math.round((r[key] / maxVal) * 100));
    const valText = metric === "avg_ms"
      ? `${formatDurationMs(r.avgMs)} · ${r.calls} 次`
      : `${r.calls} 次${r.errors > 0 ? ` (${r.errors} 错)` : ""}`;
    list.append(
      el(
        "div",
        "bar-row",
        el("div", "bar-label", el("span", { class: "dot", style: `color:var(--${r.layer === "outer" ? "ok-dot" : "accent"})` }), el("code", {}, r.name)),
        el("div", "bar-track", el("div", { class: `bar-fill ${r.layer}`, style: `width:${pct}%` })),
        el("div", "bar-val", valText),
      ),
    );
  }

  return el("div", "metrics-card", head, list);
}
