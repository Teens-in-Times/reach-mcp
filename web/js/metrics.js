// Reach Workbench Telemetry v2 Observatory & Zero-PII Friction Radar (100% CSP-safe native SVG, zero HTML sinks).
import {
  buildCellStackedBar,
  buildDualCompareBar,
  buildGaugesRow,
  buildInlineRatioBar,
  buildToolsBarChart,
  buildTrendAreaChart,
  formatCompactCount,
} from "./charts.js";
import { button, confirmAction, el, emptyBox, pill, sectionCard } from "./dom.js";
import { t } from "./i18n.js";
import { formatBytes, formatDurationMs, formatPercent, store } from "./state.js";

const AGENT_LABELS = {
  antigravity: "Antigravity",
  codex: "OpenAI Codex",
  claude_code: "Claude Code",
  gemini_cli: "Gemini CLI",
  cursor: "Cursor",
  ide_agent: "IDE Agent",
  generic: "Generic MCP",
};

const DIFF_METRIC_LABELS = {
  avg_ops_per_cell: "Ops / Cell",
  error_rate: "错误率",
  syntax_error_rate: "SyntaxError 率",
  alias_rewrite_rate: "别名重写率",
  unknown_field_rate: "未知字段率",
  compression_savings_ratio: "字节压缩率",
  inputs_adoption_rate: "INPUTS 采用率",
  raw_obj_return_rate: "裸对象返回率",
  recovery_1turn_rate: "1-Turn 自愈率",
};

const IDIOM_LABELS = {
  promise_all: "Promise.all 并发编排",
  cd: "cd() 目录切换链",
  inputs: "INPUTS 多行免转义",
  load_spill: "load(\"_out_N\") 溢出回读",
  raw_obj: "直接返回裸对象（零拆包）",
  unpack: "手动拆解 .text / .stdout",
  store: "store() 跨轮状态暂存",
  load: "load() 状态读取",
  help: "help() 按需自省",
  fence: "Markdown ``` 围栏误包",
};

const PARAM_HEATMAP_OPS = ["read", "grep", "edit", "shell", "write", "glob", "proc_open"];

function num(v) {
  const n = Number(v);
  return Number.isFinite(n) && n > 0 ? n : 0;
}

function formatAgentLabel(kind) {
  const key = String(kind || "generic");
  return Object.hasOwn(AGENT_LABELS, key) ? AGENT_LABELS[key] : key;
}

function formatDeltaBadge(val, suffix = "%", invertGood = false) {
  if (val === null || val === undefined || !Number.isFinite(Number(val))) {
    return null;
  }
  const n = Number(val);
  if (Math.abs(n) < 0.05) {
    return el("span", "obs-delta-badge", "\u0394 0.0" + suffix);
  }
  const sign = n > 0 ? "+" : "";
  const good = invertGood ? n < 0 : n > 0;
  return el(
    "span",
    good ? "obs-delta-badge up" : "obs-delta-badge down",
    `\u0394 ${sign}${n.toFixed(1)}${suffix}`,
  );
}

// ── L1: Command Strip ────────────────────────────────────────────────────────

function buildCommandStrip(v2State, v2Query, { onQueryChange, onExport, onRefresh, onReset }) {
  const win = v2State.window || "30d";
  const selectedVer = v2State.version || "all";
  const selectedAgent = v2State.agent || "all";
  const compareOn = Boolean(v2State.compareEnabled);
  const availVersions = Array.isArray(v2Query?.available_versions) ? v2Query.available_versions : [];
  const envForcedOff = Boolean(v2Query?.env_forced_off);
  const telOff = envForcedOff || v2Query?.telemetry_mode === "off";

  const verOptions = [
    el("option", { value: "all", selected: selectedVer === "all" }, t("版本: 全部")),
    el("option", { value: "current", selected: selectedVer === "current" }, t("版本: 当前")),
    ...availVersions.map((v) => {
      const ver = String(v.reach_version || "");
      const sha = v.git_sha && v.git_sha !== "unknown" ? ` (${v.git_sha})` : "";
      return el("option", { value: ver, selected: selectedVer === ver }, `v${ver}${sha}`);
    }),
  ];
  const verSelect = el(
    "select",
    {
      id: "obs-version-select",
      class: "obs-select",
      "aria-label": t("版本过滤"),
      onChange: (e) => onQueryChange?.({ version: e.target.value }, true),
    },
    ...verOptions,
  );
  verSelect.value = String(selectedVer);

  const compareBtn = el(
    "button",
    {
      id: "obs-compare-toggle",
      type: "button",
      class: "obs-compare-btn",
      "aria-pressed": String(compareOn),
      onClick: () => {
        const nextOn = !compareOn;
        onQueryChange?.(
          {
            compareEnabled: nextOn,
            compareAutoSeeded: true,
            subView: nextOn ? "diagnosis" : v2State.subView,
          },
          nextOn,
        );
      },
    },
    "\u26A1 A vs B",
  );

  const windowBar = el(
    "div",
    "seg-bar",
    ...[
      { id: "24h", label: "24h" },
      { id: "7d", label: "7d" },
      { id: "30d", label: "30d" },
      { id: "all", label: "All" },
    ].map((w) =>
      el(
        "button",
        {
          type: "button",
          class: "seg-btn",
          "aria-pressed": String(win === w.id),
          onClick: () => onQueryChange?.({ window: w.id }, true),
        },
        w.label,
      ),
    ),
  );

  const agentOptions = [
    el("option", { value: "all", selected: selectedAgent === "all" }, t("宿主: 全部")),
    ...Object.entries(AGENT_LABELS).map(([k, lbl]) =>
      el("option", { value: k, selected: selectedAgent === k }, lbl),
    ),
  ];
  const agentSelect = el(
    "select",
    {
      id: "obs-agent-select",
      class: "obs-select",
      "aria-label": t("宿主过滤"),
      onChange: (e) => onQueryChange?.({ agent: e.target.value }, true),
    },
    ...agentOptions,
  );
  agentSelect.value = String(selectedAgent);

  const exportBtn = button(t("导出"), "quiet btn-sm", () => onExport?.(), {
    id: "metrics-export-btn",
    iconName: "download",
    title: t("导出脱敏 JSON"),
  });
  const refreshBtn = button(t("刷新"), "quiet btn-sm", () => onRefresh?.(), {
    iconName: "refresh",
    title: t("刷新指标"),
  });
  const clearBtn = button(
    t("清空"),
    "danger btn-sm",
    async () => {
      const ok = await confirmAction({
        title: t("清空本地遥测数据"),
        message: t("确定同步清空内存计数、telemetry.json 与 telemetry.db 中的所有遥测记录？"),
        confirmLabel: t("确认清空"),
        danger: true,
      });
      if (ok) onReset?.();
    },
    { id: "metrics-reset-btn", iconName: "trash" },
  );

  return el(
    "div",
    { id: "obs-command-strip", class: "obs-cmd-strip" },
    el("div", "obs-cmd-group", verSelect, compareBtn, windowBar, agentSelect),
    el("div", "obs-cmd-group", exportBtn, refreshBtn, clearBtn),
  );
}

// ── L2: Executive Hero (4 Big Tabular KPIs + Dot-Matrix SVG Trend Area) ──────

function buildExecutiveHero(m, v2State, v2Query, onQueryChange) {
  const cm = m?.code_mode || {};
  const erg = m?.ergonomics || {};
  const h = v2Query?.hero || null;
  const delta = h?.delta || null;

  const cellsTotal = h ? num(h.cells_total) : num(cm.cells_total);
  const innerOpsTotal = h ? num(h.inner_ops_total) : num(cm.inner_ops_total);
  const turnsSaved = h ? num(h.turns_saved) : Math.max(0, innerOpsTotal - cellsTotal);

  const rawBytes = h ? num(h.raw_bytes_total) : num(m?.raw_output_bytes_total ?? cm.output_bytes_total);
  const outBytes = h ? num(h.out_bytes_total) : num(m?.output_bytes_total ?? cm.output_bytes_total);
  const directTokens = h ? num(h.direct_tokens_saved) : Math.floor(Math.max(0, rawBytes - outBytes) / 4);
  const replayTokens = h ? num(h.context_replay_tokens_saved_floor) : 0;
  const totalTokensSaved = h ? num(h.total_tokens_saved_floor) : directTokens;

  const avgOps = h
    ? cellsTotal > 0
      ? num(h.avg_ops_per_cell)
      : 0
    : cellsTotal > 0
      ? num(m?.avg_ops_per_cell)
      : 0;
  const compRatio = rawBytes > 0
    ? formatPercent(h ? num(h.compression_savings_ratio) : num(m?.compression_savings_ratio))
    : "0.0%";

  const hasEvents = h ? num(h.events_total) > 0 : cellsTotal > 0 || num(m?.overall_success_rate) > 0;
  const successRate = h ? num(h.cell_success_rate) : num(m?.overall_success_rate);
  const healRate = h && num(h.failed_events_total) > 0 ? formatPercent(num(h.recovery_1turn_rate)) : "--";
  const occTotal = num(erg.occ_cache_hits) + num(erg.occ_cache_misses);
  const occRate = occTotal > 0 ? formatPercent(m?.occ_hit_rate) : "--";

  const kpiPane = el(
    "div",
    "obs-hero-kpis",
    el(
      "div",
      "obs-hero-cell",
      el("div", "obs-hero-head", el("span", "obs-hero-tag", t("节省轮次 · TURNS SAVED")), formatDeltaBadge(delta?.turns_saved_pct, "%")),
      el("div", "obs-hero-val-row", el("span", "obs-hero-val", formatCompactCount(turnsSaved))),
      el("div", "obs-hero-sub", t("折叠多步往返 · {cells} Cells", { cells: cellsTotal })),
    ),
    el(
      "div",
      "obs-hero-cell",
      el("div", "obs-hero-head", el("span", "obs-hero-tag", t("省下 TOKEN · FLOOR")), formatDeltaBadge(delta?.tokens_saved_pct, "%")),
      el("div", "obs-hero-val-row", el("span", "obs-hero-val", formatCompactCount(totalTokensSaved))),
      el(
        "div",
        "obs-hero-sub",
        t("直接输出节省 {d} · 会话复利节省下界 {r}", {
          d: formatCompactCount(directTokens),
          r: formatCompactCount(replayTokens),
        }),
      ),
    ),
    el(
      "div",
      "obs-hero-cell",
      el("div", "obs-hero-head", el("span", "obs-hero-tag", "OPS / CELL"), formatDeltaBadge(delta?.ops_per_cell_diff, "")),
      el("div", "obs-hero-val-row", el("span", "obs-hero-val", avgOps.toFixed(2))),
      el("div", "obs-hero-sub", t("原语 {ops} · 字节压缩 {comp}", { ops: innerOpsTotal, comp: compRatio })),
    ),
    el(
      "div",
      "obs-hero-cell",
      el("div", "obs-hero-head", el("span", "obs-hero-tag", t("成功率 / 1-TURN 自愈")), formatDeltaBadge(delta?.success_rate_pp, "pp")),
      el(
        "div",
        "obs-hero-val-row",
        el("span", "obs-hero-val", hasEvents ? formatPercent(successRate) : "--"),
        pill(t("自愈 {r}", { r: healRate }), h && num(h.recovered_1turn_total) > 0 ? "ok" : ""),
      ),
      el(
        "div",
        "obs-hero-sub",
        t("1-Turn 恢复 {a}/{b} · OCC {occ}", {
          a: h ? num(h.recovered_1turn_total) : 0,
          b: h ? num(h.failed_events_total) : 0,
          occ: occRate,
        }),
      ),
    ),
  );

  const trendPane = buildTrendAreaChart(
    v2Query?.series || [],
    v2Query?.release_markers || [],
    v2State.trendMode || "calls_err",
    (nextMode) => onQueryChange?.({ trendMode: nextMode }, false),
  );

  return el("div", { id: "obs-executive-hero", class: "obs-hero" }, kpiPane, trendPane);
}

// ── L3 View A: Version A vs B Diff + Error & 1-Turn Recovery + Friction ──────

function buildVersionDiffCard(v2State, v2Compare, v2Query, onQueryChange) {
  const availVersions = Array.isArray(v2Compare?.available_versions)
    ? v2Compare.available_versions
    : Array.isArray(v2Query?.available_versions)
      ? v2Query.available_versions
      : [];

  const aLabel = v2Compare?.cohort_a?.label || "Version A";
  const bLabel = v2Compare?.cohort_b?.label || "Version B";

  let selectors;
  if (availVersions.length >= 2) {
    const defaultVerA =
      availVersions[availVersions.length - 2]?.reach_version ||
      availVersions[0]?.reach_version ||
      "";
    const selValA = String(
      v2State.verA || v2Compare?.cohort_a?.version || defaultVerA,
    );
    const selValB = String(
      v2State.verB ||
        v2Compare?.cohort_b?.version ||
        availVersions[availVersions.length - 1]?.reach_version ||
        "",
    );
    const selA = el(
      "select",
      {
        id: "obs-compare-ver-a",
        class: "obs-select",
        "aria-label": "Version A",
        onChange: (e) => onQueryChange?.({ verA: e.target.value }, true),
      },
      ...availVersions.map((v) =>
        el(
          "option",
          { value: v.reach_version, selected: selValA === v.reach_version },
          `A: v${v.reach_version}`,
        ),
      ),
    );
    selA.value = selValA;
    const selB = el(
      "select",
      {
        id: "obs-compare-ver-b",
        class: "obs-select",
        "aria-label": "Version B",
        onChange: (e) => onQueryChange?.({ verB: e.target.value }, true),
      },
      ...availVersions.map((v) =>
        el(
          "option",
          { value: v.reach_version, selected: selValB === v.reach_version },
          `B: v${v.reach_version}`,
        ),
      ),
    );
    selB.value = selValB;
    selectors = el("div", "obs-cmd-group", selA, el("span", "seq-arrow", "vs"), selB);
  } else {
    selectors = pill(t("需 >= 2 个版本样本以激活跨版本对比"), "");
  }

  const head = el(
    "div",
    "metrics-card-head",
    el(
      "div",
      "obs-cmd-group",
      el("div", "metrics-card-title", t("Version A vs B 并排演进对比")),
      v2Compare?.ready
        ? pill(
            `${aLabel} (${num(v2Compare.cohort_a?.cells_total)} cells) -> ${bLabel} (${num(v2Compare.cohort_b?.cells_total)} cells)`,
            "accent",
          )
        : null,
    ),
    selectors,
  );

  const diffs = Array.isArray(v2Compare?.diffs) ? v2Compare.diffs : [];
  if (!v2Compare?.ready || diffs.length === 0) {
    return el(
      "div",
      { id: "obs-version-diff", class: "obs-diff-card" },
      head,
      emptyBox(t("积累两个以上版本的本地调用记录后，此处自动亮出逐项演进增益与回归信号。")),
    );
  }

  const diffHeader = el(
    "div",
    "obs-diff-head",
    el("span", {}, t("指标")),
    el("span", "obs-diff-col-num", aLabel),
    el("span", {}, t("分布对比")),
    el("span", "obs-diff-col-num", bLabel),
    el("span", "obs-diff-col-num", t("变化 Δ")),
  );
  const list = el("div", "obs-diff-list", diffHeader);
  for (const row of diffs) {
    const isPct = row.unit === "pct";
    const fmtVal = (v) => (isPct ? formatPercent(Number(v || 0)) : Number(v || 0).toFixed(2));
    const rawDelta = Number(row.delta || 0);
    const deltaText = isPct
      ? `${rawDelta >= 0 ? "+" : ""}${(rawDelta * 100).toFixed(1)} pp`
      : `${rawDelta >= 0 ? "+" : ""}${rawDelta.toFixed(2)}`;
    const bTone = row.improved === true ? "ok" : row.improved === false ? "err" : "neutral";
    const badgeCls =
      row.improved === true ? "obs-delta-badge up" : row.improved === false ? "obs-delta-badge down" : "obs-delta-badge";
    const maxScale = isPct ? 1 : Math.max(1, Number(row.val_a || 0), Number(row.val_b || 0));
    const titleKey = Object.hasOwn(DIFF_METRIC_LABELS, row.metric_id)
      ? t(DIFF_METRIC_LABELS[row.metric_id])
      : row.metric_id;

    list.append(
      el(
        "div",
        "obs-diff-row",
        el("div", "obs-diff-name", titleKey),
        el("div", "obs-diff-num", fmtVal(row.val_a)),
        buildDualCompareBar(row.val_a, row.val_b, maxScale, bTone),
        el("div", "obs-diff-num b", fmtVal(row.val_b)),
        el("div", "obs-row-stat", el("span", badgeCls, deltaText)),
      ),
    );
  }

  return el("div", { id: "obs-version-diff", class: "obs-diff-card" }, head, list);
}

function buildErrorAndRecoveryMatrix(v2Query) {
  const errors = Array.isArray(v2Query?.errors) ? v2Query.errors : [];
  const tips = Array.isArray(v2Query?.tips) ? v2Query.tips : [];

  const errBody =
    errors.length === 0
      ? emptyBox(t("当前筛选范围内零错误记录。"))
      : el(
          "div",
          "obs-matrix-list",
          ...errors.slice(0, 10).map((row) =>
            el(
              "div",
              "obs-matrix-row",
              el(
                "div",
                "obs-err-path",
                el("span", "obs-err-cat", `${row.err_cat}/`),
                el("span", "obs-err-sub", row.err_sub),
              ),
              buildInlineRatioBar(row.share, "err"),
              el(
                "div",
                "obs-row-stat",
                `${num(row.count)} · ${t("自愈 {r}", { r: formatPercent(num(row.recovery_1turn_rate)) })}`,
              ),
            ),
          ),
        );

  const tipBody =
    tips.length === 0
      ? emptyBox(t("暂无触发报错恢复提示样本。"))
      : el(
          "div",
          "obs-matrix-list",
          ...tips.slice(0, 10).map((tip) => {
            const rate = num(tip.recovery_1turn_rate);
            const tone = rate >= 0.65 ? "ok" : rate >= 0.35 ? "accent" : "warn";
            return el(
              "div",
              "obs-matrix-row",
              el("div", "obs-err-path", el("code", {}, tip.tip_emitted)),
              buildInlineRatioBar(rate, tone),
              el(
                "div",
                "obs-row-stat",
                `${num(tip.recovered_count)}/${num(tip.emitted_count)} (${formatPercent(rate)})`,
              ),
            );
          }),
        );

  return el(
    "div",
    { id: "obs-error-matrix", class: "metrics-grid-2" },
    el(
      "div",
      "metrics-card",
      el(
        "div",
        "metrics-card-head",
        el("div", "metrics-card-title", t("二级错误根因分布（受控零原文枚举）")),
        pill(t("{n} 类", { n: errors.length }), errors.length > 0 ? "err" : ""),
      ),
      errBody,
    ),
    el(
      "div",
      "metrics-card",
      el(
        "div",
        "metrics-card-head",
        el("div", "metrics-card-title", t("恢复提示 (tip_emitted) 与 1-Turn 自愈率")),
        pill(t("{n} 项", { n: tips.length }), tips.length > 0 ? "accent" : ""),
      ),
      tipBody,
    ),
  );
}

// ── L3 View B: Sequence Chip Flow + Parameter Presence Heatmap + Idioms ──────

function renderSequenceChips(motif) {
  const parts = String(motif || "").split("->").filter(Boolean);
  const nodes = [];
  parts.forEach((step, idx) => {
    if (idx > 0) nodes.push(el("span", "seq-arrow", "\u2192"));
    const isRepeat = step.endsWith("+");
    nodes.push(el("span", isRepeat ? "seq-node-chip repeat" : "seq-node-chip", step));
  });
  return el("div", "seq-chip-chain", ...nodes);
}

function buildSequenceMotifsCard(v2Query) {
  const seqs = Array.isArray(v2Query?.sequences) ? v2Query.sequences : [];
  if (seqs.length === 0) {
    return el(
      "div",
      { id: "obs-seq-motifs", class: "metrics-card" },
      el("div", "metrics-card-title", t("Top 工具编排序列流 (Collapsed Motifs)")),
      emptyBox(t("等待 Code Mode 内层工具编排调用记录。")),
    );
  }
  const maxCount = Math.max(1, ...seqs.map((s) => num(s.count)));
  const rows = seqs.map((s, idx) => {
    const errRate = num(s.error_rate);
    const errPct = formatPercent(errRate);
    return el(
      "div",
      "obs-seq-row",
      el(
        "div",
        "obs-seq-lead",
        el("span", "obs-seq-rank", String(idx + 1).padStart(2, "0")),
        renderSequenceChips(s.seq_motif),
      ),
      buildInlineRatioBar(num(s.count) / maxCount, "accent", errRate),
      el(
        "div",
        "obs-row-stat obs-seq-stats",
        el("span", "obs-stat-strong", `${num(s.count)}x`),
        el("span", "obs-stat-sep", "·"),
        el("span", {}, formatDurationMs(Math.round(num(s.avg_dur_ms)))),
        el("span", "obs-stat-sep", "·"),
        el("span", errRate >= 0.15 ? "text-err" : errRate > 0 ? "text-warn" : "", `${errPct} err`),
      ),
    );
  });
  return el(
    "div",
    { id: "obs-seq-motifs", class: "metrics-card" },
    el(
      "div",
      "metrics-card-head",
      el("div", "metrics-card-title", t("Top 工具编排序列流 (Collapsed Motifs)")),
      pill(t("Top {n} 序列", { n: seqs.length }), "accent"),
    ),
    el("div", "obs-seq-list", ...rows),
  );
}

function buildParamHeatmapCard(v2State, v2Query, onQueryChange) {
  const matrix = v2Query?.param_matrix || {};
  const extraOps = Object.keys(matrix).filter((k) => !PARAM_HEATMAP_OPS.includes(k));
  const opsList = [...PARAM_HEATMAP_OPS, ...extraOps];
  const activeOp = opsList.includes(v2State.paramOp) ? v2State.paramOp : "read";

  const opTabs = el(
    "div",
    "obs-op-tabs",
    ...opsList.map((op) =>
      el(
        "button",
        {
          type: "button",
          class: "obs-op-tab",
          "data-op": op,
          "aria-pressed": String(activeOp === op),
          onClick: () => onQueryChange?.({ paramOp: op }, false),
        },
        op,
      ),
    ),
  );

  const paramRows = Object.hasOwn(matrix, activeOp) && Array.isArray(matrix[activeOp]) ? matrix[activeOp] : [];
  if (paramRows.length === 0) {
    return el(
      "div",
      { id: "obs-param-heatmap", class: "metrics-card" },
      el("div", "metrics-card-title", t("参数存在热力矩阵（仅白名单键名 · 零参数值）")),
      opTabs,
      emptyBox(t("暂无该原语参数元数据。")),
    );
  }

  const totalOpCalls = num(paramRows[0]?.total_calls);
  const buildHeatRow = (row) => {
    const present = num(row.present_calls);
    const usage = num(row.usage_rate);
    const errCalls = num(row.error_calls);
    const errRate = num(row.error_rate);
    const isUnused = totalOpCalls > 0 && present === 0;
    const isRisky = present >= 2 && errRate >= 0.25;

    const agentCells = Object.entries(row.by_agent || {}).map(([ag, st]) => {
      const agUsage = formatPercent(num(st.usage_rate));
      const agErr = num(st.error_calls);
      const cls =
        agErr > 0 && num(st.error_rate) >= 0.25
          ? "obs-agent-cell risky"
          : num(st.usage_rate) >= 0.5
            ? "obs-agent-cell hot"
            : "obs-agent-cell";
      return el(
        "span",
        cls,
        `${formatAgentLabel(ag)} ${agUsage}${agErr > 0 ? ` (${agErr} err)` : ""}`,
      );
    });

    return el(
      "div",
      "obs-heat-row",
      el(
        "div",
        isUnused ? "obs-heat-param unused" : "obs-heat-param",
        el("code", {}, row.param_key),
        isUnused ? pill(t("0 使用"), "") : null,
        isRisky ? pill(t("高危"), "err") : null,
      ),
      buildInlineRatioBar(usage, isRisky ? "warn" : "accent", errRate),
      el(
        "div",
        "obs-row-stat",
        `${formatPercent(usage)} (${present}/${totalOpCalls})${errCalls > 0 ? ` · ${formatPercent(errRate)} err` : ""}`,
      ),
      el(
        "div",
        "obs-heat-agents",
        ...(agentCells.length > 0 ? agentCells : [el("span", "muted small", "--")]),
      ),
    );
  };
  const usedRows = paramRows.filter((r) => !(totalOpCalls > 0 && num(r.present_calls) === 0));
  const unusedRows = paramRows.filter((r) => totalOpCalls > 0 && num(r.present_calls) === 0);
  const heatHead = el(
    "div",
    "obs-heat-head",
    el("span", {}, t("参数键名")),
    el("span", {}, t("调用占比")),
    el("span", "obs-heat-head-num", t("覆盖 / 错误")),
    el("span", "obs-heat-head-num", t("分宿主分布")),
  );
  const body = el("div", "obs-heat-table", heatHead);
  if (usedRows.length > 0 && unusedRows.length > 0) {
    for (const row of usedRows) body.append(buildHeatRow(row));
    body.append(
      el(
        "details",
        "obs-unused-params",
        el("summary", {}, t("展开其余 {n} 个未触发参数 (0 使用)", { n: unusedRows.length })),
        ...unusedRows.map(buildHeatRow),
      ),
    );
  } else {
    for (const row of paramRows) body.append(buildHeatRow(row));
  }

  return el(
    "div",
    { id: "obs-param-heatmap", class: "metrics-card" },
    el(
      "div",
      "metrics-card-head",
      el("div", "metrics-card-title", t("参数存在热力矩阵（使用率 + 出错率，零参数值落盘）")),
      pill(`tools.${activeOp} · ${totalOpCalls} calls`, "accent"),
    ),
    opTabs,
    body,
  );
}

function buildIdiomAdoptionCard(v2Query) {
  const idioms = v2Query?.idioms || {};
  const items = Array.isArray(idioms.items) ? idioms.items : [];
  const totalCells = num(idioms.exec_cells_total);
  const posCalls = num(idioms.pos_calls);
  const objCalls = num(idioms.obj_calls);
  const posRate = num(idioms.pos_rate);

  const shellFlavors = Object.entries(idioms.shell_flavors || {});
  const flavorPills = shellFlavors.map(([flavor, cnt]) => pill(`shell:${flavor} (${num(cnt)})`, "cyan"));
  const formPills = [
    pill(t("位置参数 pos {n} ({p})", { n: posCalls, p: formatPercent(posRate) }), "accent"),
    pill(t("对象参数 obj {n}", { n: objCalls }), ""),
    ...flavorPills,
  ];

  const rows =
    items.length === 0
      ? emptyBox(t("等待 Code Mode JS 编排特征采样。"))
      : el(
          "div",
          "obs-idiom-grid",
          ...items.map((it) => {
            const label = Object.hasOwn(IDIOM_LABELS, it.id) ? t(IDIOM_LABELS[it.id]) : it.id;
            const isAntiPattern = it.id === "unpack" || it.id === "fence";
            const rate = num(it.rate);
            const cnt = num(it.count);
            const tone = isAntiPattern ? (cnt > 0 ? "warn" : "muted") : rate > 0 ? "ok" : "muted";
            return el(
              "div",
              cnt > 0 ? "obs-idiom-item active" : "obs-idiom-item",
              el(
                "div",
                "obs-idiom-top",
                el("span", "obs-idiom-name", label),
                el("span", "obs-row-stat", `${formatPercent(rate)} (${cnt}/${totalCells})`),
              ),
              buildInlineRatioBar(rate, tone),
            );
          }),
        );

  return el(
    "div",
    { id: "obs-idiom-bars", class: "metrics-card" },
    el(
      "div",
      "metrics-card-head",
      el("div", "metrics-card-title", t("Code Mode 编排原语采纳度与调用形态")),
      el("div", "pill-list", ...formPills),
    ),
    rows,
  );
}

// ── Shared M0 Friction Radar & Per-Agent / Runtime Detail Helpers ────────────

function buildAgentEfficiencyTable(byAgent) {
  const entries = Object.entries(byAgent || {});
  if (entries.length === 0) {
    return el("div", "empty-inline", el("span", "dot"), el("span", {}, t("暂无分宿主编排统计。")));
  }
  entries.sort((a, b) => num(b[1]?.inner_ops_total) - num(a[1]?.inner_ops_total) || num(b[1]?.cells_total) - num(a[1]?.cells_total));

  const tbody = el("tbody");
  for (const [kind, s] of entries) {
    const cells = num(s.cells_total);
    const completed = num(s.cells_completed);
    const failed = num(s.cells_failed);
    const ops = num(s.inner_ops_total);
    const avgOps = cells > 0 ? num(s.avg_ops_per_cell ?? ops / cells).toFixed(2) : "--";
    const hasActivity = ops > 0 || cells > 0;
    const rawBytes = num(s.raw_output_bytes_total);
    const outBytes = num(s.output_bytes_total);
    const compRatio = rawBytes > 0 ? formatPercent(num(s.compression_savings_ratio)) : formatPercent(0);

    tbody.append(
      el(
        "tr",
        {},
        el("td", {}, pill(formatAgentLabel(kind), kind === "generic" ? "" : "accent")),
        el("td", "num", failed > 0 ? t("{a}/{b} ({c} 失败)", { a: completed, b: cells, c: failed }) : `${completed}/${cells}`),
        el("td", "num", String(ops)),
        el("td", "num", avgOps),
        el("td", "num", hasActivity ? formatPercent(s.success_rate) : "--"),
        el("td", "num", `${num(s.dialect_hits)} / ${num(s.alias_rewrites)} / ${num(s.unknown_fields)}`),
        el("td", "num", rawBytes > 0 ? `${formatBytes(rawBytes)} -> ${formatBytes(outBytes)} (-${compRatio})` : formatBytes(outBytes)),
      ),
    );
  }

  return el(
    "div",
    { id: "metrics-by-agent", class: "data-table-wrap" },
    el(
      "table",
      "data-table",
      el(
        "thead",
        {},
        el(
          "tr",
          {},
          el("th", {}, t("编码宿主")),
          el("th", {}, t("Cell (完成/总计)")),
          el("th", {}, t("原语调用")),
          el("th", {}, "ops/cell"),
          el("th", {}, t("成功率")),
          el("th", {}, t("方言 / 重写 / 未知字段")),
          el("th", {}, t("字节压缩 (原始 -> 投递)")),
        ),
      ),
      tbody,
    ),
  );
}

function buildTopFrictionRankCard(id, title, items, emptyText, tone) {
  const list = Array.isArray(items) ? items : [];
  if (list.length === 0) {
    return el("div", { id, class: "metrics-card" }, el("div", "metrics-card-title", title), emptyBox(emptyText));
  }
  const tbody = el("tbody");
  for (const row of list.slice(0, 10)) {
    tbody.append(
      el(
        "tr",
        {},
        el("td", {}, pill(formatAgentLabel(row.agent), "accent")),
        el("td", {}, el("code", {}, row.op || "--")),
        el("td", {}, el("code", {}, row.field || "--")),
        el("td", "num", pill(String(num(row.count)), tone)),
      ),
    );
  }
  return el(
    "div",
    { id, class: "metrics-card" },
    el("div", "metrics-card-title", title),
    el(
      "div",
      "data-table-wrap",
      el(
        "table",
        "data-table",
        el("thead", {}, el("tr", {}, el("th", {}, t("宿主")), el("th", {}, t("操作")), el("th", {}, t("参数名")), el("th", {}, t("次数")))),
        tbody,
      ),
    ),
  );
}

function buildMicroDeltaCandidatesCard(candidates) {
  const list = Array.isArray(candidates) ? candidates : [];
  if (list.length === 0) return null;
  const pills = list.map((c) =>
    pill(`${formatAgentLabel(c.agent)} · ${c.op}.${c.field} (${num(c.count)})`, "warn"),
  );
  return el(
    "div",
    { id: "metrics-micro-delta-candidates", class: "metrics-card" },
    el("div", "metrics-card-title", t("Micro-Delta 候选建议（只读，别名重写 >= 5）")),
    el("div", "pill-list", ...pills),
  );
}

function buildToolsTable(outerEntries, innerEntries) {
  const rows = [
    ...outerEntries.map(([name, s]) => ({ kind: t("外层"), tone: "ok", name, ...s })),
    ...innerEntries.map(([name, s]) => ({ kind: t("原语"), tone: "accent", name, ...s })),
  ];
  if (rows.length === 0) return emptyBox(t("暂无工具调用统计。"));

  const tbody = el("tbody");
  for (const r of rows) {
    const avg = r.calls > 0 ? Math.round((r.total_duration_ms || 0) / r.calls) : 0;
    tbody.append(
      el(
        "tr",
        {},
        el("td", {}, pill(r.kind, r.tone)),
        el("td", {}, el("code", {}, r.name)),
        el("td", "num", String(r.calls || 0)),
        el("td", "num", r.errors > 0 ? pill(String(r.errors), "err") : "0"),
        el("td", "num", formatDurationMs(avg)),
        el("td", "num", formatDurationMs(r.max_duration_ms || 0)),
      ),
    );
  }
  return el(
    "div",
    "data-table-wrap",
    el(
      "table",
      "data-table",
      el(
        "thead",
        {},
        el("tr", {}, el("th", {}, t("层级")), el("th", {}, t("名称")), el("th", {}, t("调用")), el("th", {}, t("错误")), el("th", {}, t("平均耗时")), el("th", {}, t("最大耗时"))),
      ),
      tbody,
    ),
  );
}

function buildFrictionTable(friction) {
  const list = Array.isArray(friction) ? friction : [];
  if (list.length === 0) return emptyBox(t("暂无最近摩擦事件。"));
  const tbody = el("tbody");
  for (const item of list.slice(-20).reverse()) {
    tbody.append(
      el(
        "tr",
        {},
        el("td", {}, el("code", {}, item.tool || "--")),
        el("td", {}, pill(item.code || "ERR", "err")),
        el("td", {}, item.principal || "--"),
        el("td", "num", formatDurationMs(item.duration_ms || 0)),
      ),
    );
  }
  return el(
    "div",
    "data-table-wrap",
    el(
      "table",
      "data-table",
      el("thead", {}, el("tr", {}, el("th", {}, t("工具 / 原语")), el("th", {}, t("错误码")), el("th", {}, "Principal"), el("th", {}, t("耗时")))),
      tbody,
    ),
  );
}

// ── Top-Level Observatory Entry ──────────────────────────────────────────────

export function buildPrivacyBadge(v2Query) {
  const envForcedOff = Boolean(v2Query?.env_forced_off);
  const telOff = envForcedOff || v2Query?.telemetry_mode === "off";
  return el(
    "span",
    {
      id: "obs-privacy-badge",
      class: telOff ? "obs-privacy-badge off" : "obs-privacy-badge",
    },
    el("span", "dot"),
    envForcedOff
      ? t("遥测已关闭（REACH_TELEMETRY=off 覆盖）")
      : telOff
        ? t("遥测已关闭 · 零落盘")
        : t("本地 SQLite · 零外发"),
  );
}

export function buildMetricsSection(
  m,
  { v2, onReset, onRefresh, onExport, onQueryChange, onChangeChartMetric, embedded = false } = {},
) {
  const v2State = v2 || store.telemetryV2 || {};
  const v2Query = v2State.query || null;
  const v2Compare = v2State.compare || null;

  const headerActions = [
    buildPrivacyBadge(v2Query),
    el(
      "span",
      { id: "metrics-uptime", class: "pill accent" },
      m ? t("运行 {dur}", { dur: formatDurationMs(m.uptime_ms) }) : t("运行 --"),
    ),
  ];

  const commandStrip = buildCommandStrip(v2State, v2Query, {
    onQueryChange,
    onExport,
    onRefresh,
    onReset,
  });

  if (!m && !v2Query) {
    if (embedded) {
      return el("div", "obs-embedded-body", commandStrip, emptyBox(t("暂无指标数据。")));
    }
    return sectionCard(
      t("Telemetry v2 本地观测台 & 摩擦雷达"),
      t("本地 SQLite 版本化可观测性与零 PII 诊断。"),
      headerActions,
      [commandStrip, emptyBox(t("暂无指标数据。"))],
    );
  }

  const mSafe = m || {};
  const outerEntries = Object.entries(mSafe.outer_tools || {});
  const innerEntries = Object.entries(mSafe.inner_ops || {});
  const totalCalls =
    outerEntries.reduce((a, [, s]) => a + num(s.calls), 0) +
    innerEntries.reduce((a, [, s]) => a + num(s.calls), 0);
  const cm = mSafe.code_mode || {};
  const erg = mSafe.ergonomics || {};
  const cellsTotal = num(cm.cells_total);
  const outBytes = num(mSafe.output_bytes_total ?? cm.output_bytes_total);
  const rawBytes = num(mSafe.raw_output_bytes_total ?? outBytes);
  const compRatio = rawBytes > 0 ? formatPercent(num(mSafe.compression_savings_ratio)) : "0.0%";
  const occTotal = num(erg.occ_cache_hits) + num(erg.occ_cache_misses);

  const hero = buildExecutiveHero(mSafe, v2State, v2Query, onQueryChange);

  const activeSubView = v2State.subView === "preferences" ? "preferences" : "diagnosis";
  const subViewBar = el(
    "div",
    { id: "obs-view-tabs", class: "obs-subview-bar" },
    el(
      "div",
      "seg-bar",
      ...[
        { id: "diagnosis", label: t("视图 A · 版本对比 & 错误诊断") },
        { id: "preferences", label: t("视图 B · 模型偏好 & 编排雷达") },
      ].map((tab) =>
        el(
          "button",
          {
            type: "button",
            class: "seg-btn",
            "data-subview": tab.id,
            "aria-pressed": String(activeSubView === tab.id),
            onClick: () => onQueryChange?.({ subView: tab.id }, false),
          },
          tab.label,
        ),
      ),
    ),
    el(
      "span",
      "obs-hero-tag",
      v2Query?.current_version
        ? `v${v2Query.current_version} (${v2Query.current_git_sha || "local"})`
        : "ZERO-PII LOCAL OBSERVATORY",
    ),
  );

  const cellCard = el(
    "div",
    "metrics-card",
    el("div", "metrics-card-title", t("Code Mode Cell 与 Spill 分布")),
    buildCellStackedBar(cm),
    el(
      "div",
      "pill-list",
      pill(t("总计 {n}", { n: cellsTotal })),
      pill(t("完成 {n}", { n: num(cm.cells_completed) }), "ok"),
      pill(t("失败 {n}", { n: num(cm.cells_failed) }), num(cm.cells_failed) > 0 ? "err" : ""),
      pill(t("Yielded {n}", { n: num(cm.cells_yielded) }), num(cm.cells_yielded) > 0 ? "warn" : ""),
      pill(t("取消 {n}", { n: num(cm.cells_cancelled) })),
      pill(t("输出截断 {n}", { n: num(cm.output_truncated_cells) }), num(cm.output_truncated_cells) > 0 ? "warn" : ""),
      pill(t("Spill 落盘 {n}", { n: num(cm.spill_to_store_count) })),
      pill(t("Spill 回读 {n}", { n: num(cm.spill_reads_count) })),
    ),
  );

  const ergCard = el(
    "div",
    { id: "metrics-ergonomics", class: "metrics-card" },
    el("div", "metrics-card-title", t("AI 友好度与运行时能力指标")),
    el(
      "div",
      "erg-grid",
      pill(t("方言命中 {n}", { n: num(erg.dialect_hits) }), num(erg.dialect_hits) > 0 ? "ok" : ""),
      pill(t("别名重写 {n}", { n: num(erg.alias_rewrites) })),
      pill(t("未知字段 {n}", { n: num(erg.unknown_fields) }), num(erg.unknown_fields) > 0 ? "warn" : ""),
      pill(t("上限钳位 {n}", { n: num(erg.bound_clamps) })),
      pill(t("Dedent 自愈 {n}", { n: num(erg.dedent_edit_hits) }), num(erg.dedent_edit_hits) > 0 ? "ok" : ""),
      pill(t("Edit 未命中 {n}", { n: num(erg.edit_not_found_count) }), num(erg.edit_not_found_count) > 0 ? "warn" : ""),
      pill(t("Shell Hint {n}", { n: num(erg.shell_hints_emitted) })),
      pill(t("Sandbox Tip {n}", { n: num(erg.sandbox_tips_emitted) })),
      pill(t("音频输出 {n}", { n: num(erg.media_audio_emits) }), num(erg.media_audio_emits) > 0 ? "cyan" : ""),
      pill(t("流式下载 {n}", { n: num(erg.transfer_downloads) }), num(erg.transfer_downloads) > 0 ? "cyan" : ""),
      pill(t("Shell 压缩节省 {n}", { n: formatBytes(erg.shell_compact_bytes_saved) }), num(erg.shell_compact_bytes_saved) > 0 ? "ok" : ""),
      pill(t("总字节压缩 {n}", { n: compRatio }), rawBytes > outBytes ? "ok" : ""),
      pill(t("Proc 游标缺口 {n}", { n: num(erg.proc_cursor_gap_events) }), num(erg.proc_cursor_gap_events) > 0 ? "warn" : ""),
      pill(t("进度通知 {n}", { n: num(erg.progress_notifications_sent) })),
      pill(t("策略 Hook 拦截 {n}", { n: num(erg.policy_hook_denials) }), num(erg.policy_hook_denials) > 0 ? "err" : ""),
    ),
  );

  const hasAliasFriction = Array.isArray(mSafe.top_alias_rewrites) && mSafe.top_alias_rewrites.length > 0;
  const hasUnknownFriction = Array.isArray(mSafe.top_unknown_fields) && mSafe.top_unknown_fields.length > 0;
  const frictionRadarGrid =
    hasAliasFriction || hasUnknownFriction
      ? el(
          "div",
          "metrics-grid-2",
          buildTopFrictionRankCard(
            "metrics-top-aliases",
            t("Top 10 回退别名重写榜"),
            mSafe.top_alias_rewrites,
            t("暂无未公布别名重写记录。"),
            "warn",
          ),
          buildTopFrictionRankCard(
            "metrics-top-unknown-fields",
            t("Top 10 未知字段摩擦榜（零 PII 脱敏）"),
            mSafe.top_unknown_fields,
            t("暂无未知字段报错记录。"),
            "err",
          ),
        )
      : el(
          "div",
          "obs-zero-friction",
          el("span", "status-dot"),
          el("span", {}, t("零摩擦信号：当前统计周期无回退别名重写与未知字段报错。")),
        );

  const runtimeDetails = el(
    "details",
    { id: "obs-runtime-details", class: "accordion accordion-subtle" },
    el(
      "summary",
      {},
      el(
        "span",
        "accordion-summary-main",
        el("span", {}, t("展开进程内存快照、原语耗时明细与最近摩擦队列")),
        el("span", "accordion-meta", t("内存 · 原语耗时 · 摩擦队列")),
      ),
    ),
    buildGaugesRow(mSafe, totalCalls, cellsTotal, occTotal),
    el("div", "metrics-grid-2", cellCard, ergCard),
    buildToolsBarChart(outerEntries, innerEntries, store.chartMetric || "calls", onChangeChartMetric),
    el("div", "metrics-card", el("div", "metrics-card-title", t("工具与原语明细")), buildToolsTable(outerEntries, innerEntries)),
    el("div", "metrics-card", el("div", "metrics-card-title", t("最近摩擦事件")), buildFrictionTable(mSafe.recent_friction)),
  );

  const subViewNodes =
    activeSubView === "preferences"
      ? [
          buildSequenceMotifsCard(v2Query),
          buildParamHeatmapCard(v2State, v2Query, onQueryChange),
          buildIdiomAdoptionCard(v2Query),
        ]
      : [
          v2State.compareEnabled
            ? buildVersionDiffCard(v2State, v2Compare, v2Query, onQueryChange)
            : null,
          buildErrorAndRecoveryMatrix(v2Query),
          buildMicroDeltaCandidatesCard(mSafe.micro_delta_candidates),
          frictionRadarGrid,
          el("div", "metrics-card", el("div", "metrics-card-title", t("分宿主编排效率对比")), buildAgentEfficiencyTable(mSafe.by_agent)),
          runtimeDetails,
        ];

  if (embedded) {
    return el(
      "div",
      "obs-embedded-body",
      commandStrip,
      activeSubView === "preferences" ? null : hero,
      ...subViewNodes,
    );
  }
  return sectionCard(
    t("Telemetry v2 本地观测台 & 摩擦雷达"),
    t("本地 SQLite 版本化可观测性与零 PII 诊断。"),
    headerActions,
    [commandStrip, hero, subViewBar, ...subViewNodes],
  );
}
