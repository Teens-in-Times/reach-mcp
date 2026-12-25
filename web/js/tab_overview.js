// Tab 1: Overview — Unified Core + Connect status cards and quick actions.
import { $, button, copyText, el, pill, sectionCard, statCard } from "./dom.js";
import { store } from "./state.js";

function summarizeConnect(state, connectData) {
  const snap = state?.connect || connectData?.status || null;
  const binAvail = Boolean(state?.connect_binary_available ?? connectData?.binary_available);
  if (!binAvail) {
    return { badge: pill("未检测到 reach-connect", "warn"), detail: "未在同级目录或 PATH 中发现 reach-connect", endpoints: 0, connected: 0 };
  }
  if (!snap) {
    return { badge: pill("未运行 / 无快照"), detail: "尚未启动隧道或未生成状态快照", endpoints: 0, connected: 0 };
  }
  const eps = Array.isArray(snap.endpoints) ? snap.endpoints : [];
  const connected = eps.filter((e) => e.state === "connected" || e.state === "listening").length;
  if (snap.stale) {
    return { badge: pill(`快照过期 (${snap.age_secs}s)`, "warn"), detail: `PID ${snap.pid} · ${connected}/${eps.length} 端点在线`, endpoints: eps.length, connected };
  }
  const tone = connected > 0 ? "ok" : eps.length > 0 ? "warn" : "";
  return { badge: pill(`在线 · ${connected}/${eps.length} 端点`, tone), detail: `PID ${snap.pid} · 目标 ${snap.target || "--"}`, endpoints: eps.length, connected };
}

export function renderOverviewTab(actions = {}) {
  const root = $("panel-overview");
  if (!root) return;
  const st = store.state;
  if (!st) {
    root.replaceChildren(sectionCard("概览", "正在加载运行状态...", [], []));
    return;
  }

  const activeClients = (st.clients || []).filter((c) => !c.revoked).length;
  const connSummary = summarizeConnect(st, store.connectData);

  const quickActions = [
    button("刷新状态", "quiet", () => actions.onRefresh?.(), { id: "overview-refresh-btn" }),
    button("重启 Core", "primary", () => actions.onRestartCore?.(), {
      id: "overview-restart-core-btn",
      disabled: store.restarting,
    }),
    button("启动 Connect", "quiet", () => actions.onConnectAction?.("start"), {
      disabled: !st.connect_binary_available,
    }),
    button("重启 Connect", "quiet", () => actions.onConnectAction?.("restart"), {
      disabled: !st.connect_binary_available,
    }),
    button("停止 Connect", "danger", () => actions.onConnectAction?.("stop"), {
      disabled: !st.connect_binary_available,
    }),
  ];

  const coreStats = el(
    "div",
    "grid-4",
    statCard("有效密钥", activeClients, `总计 ${(st.clients || []).length} 条凭证`),
    statCard("活跃会话 / Cell", st.active_cells ?? 0, `JS 引擎：${st.js_engine || "--"}`),
    statCard("活跃任务", st.active_tasks ?? 0, `账本 ${st.ledger?.tasks ?? 0}/${st.ledger?.tasks_limit ?? 0}`),
    statCard("活跃终端", st.active_terminals ?? 0, `后端：${st.terminal_backend || "--"}`),
  );

  const coreMeta = el(
    "div",
    "grid-2",
    el(
      "div",
      "stat-card",
      el("span", "meta-label", "Reach Core 运行环境"),
      el(
        "div",
        "pill-list",
        pill(`v${st.version || "--"}`, "ok"),
        pill(`OS: ${st.os || "--"}`),
        pill(`Shell: ${st.shell || "--"}`),
        pill(`Mode: ${st.effective_mode || st.server_mode || "--"}`),
        pill(`Surface: ${st.effective_surface || st.tool_surface || "--"}`),
      ),
      el("div", "stat-sub", `REACH_HOME: ${st.home_dir || "--"}`),
      el("div", "stat-sub", `默认目录: ${st.default_cwd || "--"}`),
      el("div", "stat-sub", `监听: MCP ${st.listen || "--"} · Admin ${st.admin_listen || "--"}`),
    ),
    el(
      "div",
      "stat-card",
      el("span", "meta-label", "MCP 入口与连接器隧道"),
      el(
        "div",
        "row-title",
        el("code", { id: "overview-mcp-url" }, st.local_mcp || "--"),
        button("复制", "text-button", () => copyText(st.local_mcp || "", "已复制 MCP 地址")),
      ),
      el("div", "pill-list", connSummary.badge, pill(`主机标签: ${st.host_label || "--"}`)),
      el("div", "stat-sub", connSummary.detail),
    ),
  );

  const overviewCard = sectionCard(
    "系统概览",
    "统一查看 Reach Core 与 reach-connect 隧道状态，并执行快捷运维操作。",
    quickActions,
    [coreStats, el("div", { class: "stack" }, coreMeta)],
  );

  root.replaceChildren(overviewCard);
}
