// Tab 1: Overview — Live topology map, interactive KPI cards, environment metadata, and quick actions.
import { $, button, confirmAction, copyText, el, pill, pillDot, sectionCard, statCard } from "./dom.js";
import { formatTerminalBackend, store } from "./state.js";
import { buildTopologyCard } from "./topology.js";

function summarizeConnect(state, connectData) {
  const snap = state?.connect || connectData?.status || null;
  const binAvail = Boolean(state?.connect_binary_available ?? connectData?.binary_available);
  if (!binAvail) {
    return { badge: pill("未检测到 reach-connect", "warn"), detail: "未在同级目录或 PATH 中发现 reach-connect" };
  }
  if (!snap) {
    return { badge: pill("未运行 / 无快照"), detail: "尚未启动隧道或未生成状态快照" };
  }
  const eps = Array.isArray(snap.endpoints) ? snap.endpoints : [];
  const connected = eps.filter((e) => e.state === "connected" || e.state === "listening").length;
  if (snap.stale) {
    return { badge: pill(`快照过期 (${snap.age_secs}s)`, "warn"), detail: `PID ${snap.pid} · ${connected}/${eps.length} 端点在线` };
  }
  const tone = connected > 0 ? "ok" : eps.length > 0 ? "warn" : "";
  return { badge: pillDot(`在线 · ${connected}/${eps.length} 端点`, tone, connected > 0), detail: `PID ${snap.pid} · 目标 ${snap.target || "--"}` };
}

function kvCopyRow(label, value, copyMsg) {
  return [
    el("dt", {}, label),
    el(
      "dd",
      {},
      el("span", { class: "kv-val", title: value || "" }, value || "--"),
      value ? button("复制", "text-button", () => copyText(value, copyMsg), { iconName: "copy" }) : null,
    ),
  ];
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
    button("刷新", "quiet btn-sm", () => actions.onRefresh?.(), { id: "overview-refresh-btn", iconName: "refresh" }),
    button("重启 Core", "primary btn-sm", async () => {
      const ok = await confirmAction({
        title: "重启 Reach Core",
        message: "重启后当前管理页会话将立即失效，已连接的活跃终端或运行中任务也会中断，确认继续？",
        confirmLabel: "确认重启",
        danger: true,
      });
      if (ok) actions.onRestartCore?.();
    }, { id: "overview-restart-core-btn", disabled: store.restarting, iconName: "power" }),
    button("启动 Connect", "quiet btn-sm", () => actions.onConnectAction?.("start"), {
      disabled: !st.connect_binary_available,
      iconName: "play",
    }),
    button("重启 Connect", "quiet btn-sm", () => actions.onConnectAction?.("restart"), {
      disabled: !st.connect_binary_available,
      iconName: "rotate",
    }),
    button("停止 Connect", "danger btn-sm", async () => {
      const ok = await confirmAction({
        title: "停止连接器隧道",
        message: "停止 reach-connect 将断开所有远端 SSH / TLS / Relay 转发端点，确定继续？",
        confirmLabel: "停止隧道",
        danger: true,
      });
      if (ok) actions.onConnectAction?.("stop");
    }, { disabled: !st.connect_binary_available, iconName: "stop" }),
  ];

  const coreStats = el(
    "div",
    "grid-4",
    statCard("有效密钥", activeClients, `总计 ${(st.clients || []).length} 条凭证`, {
      iconName: "key",
      tone: "ok",
      onClick: () => actions.onSelectTab?.("credentials"),
    }),
    statCard("活跃会话 / Cell", st.active_cells ?? 0, `JS 引擎：${st.js_engine || "--"}`, {
      iconName: "code",
      tone: "",
      onClick: () => actions.onSelectTab?.("settings"),
    }),
    statCard("活跃任务", st.active_tasks ?? 0, `账本 ${st.ledger?.tasks ?? 0}/${st.ledger?.tasks_limit ?? 0}`, {
      iconName: "activity",
      tone: "cyan",
      onClick: () => actions.onSelectTab?.("runtime"),
    }),
    statCard("活跃终端", st.active_terminals ?? 0, `后端：${formatTerminalBackend(st.terminal_backend)}`, {
      iconName: "terminal",
      tone: "warn",
      onClick: () => actions.onSelectTab?.("runtime"),
    }),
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
        pillDot(`v${st.version || "--"}`, "ok", false),
        pill(`OS: ${st.os || "--"}`, "accent"),
        pill(`Shell: ${st.shell || "--"}`),
        pill(`Mode: ${st.effective_mode || st.server_mode || "--"}`),
        pill(`Surface: ${st.effective_surface || st.tool_surface || "--"}`),
      ),
      el(
        "dl",
        "kv-list",
        ...kvCopyRow("REACH_HOME", st.home_dir, "已复制 REACH_HOME"),
        ...kvCopyRow("默认目录", st.default_cwd, "已复制默认目录"),
        el("dt", {}, "监听端口"),
        el("dd", {}, `MCP ${st.listen || "--"} · Admin ${st.admin_listen || "--"}`),
      ),
    ),
    el(
      "div",
      "stat-card",
      el("span", "meta-label", "MCP 入口与连接器隧道"),
      el(
        "div",
        "row-title",
        el("code", { id: "overview-mcp-url" }, st.local_mcp || "--"),
        button("复制", "text-button", () => copyText(st.local_mcp || "", "已复制 MCP 地址"), { iconName: "copy" }),
      ),
      el("div", "pill-list", connSummary.badge, pill(`主机标签: ${st.host_label || "--"}`, "cyan")),
      el("div", "stat-sub", connSummary.detail),
    ),
  );

  const overviewCard = sectionCard(
    "核心指标与运行详情",
    "点击指标卡片可直达对应面板，右上角提供 Core 与连接器快捷运维控制。",
    quickActions,
    [el("div", "stack-lg", coreStats, coreMeta)],
  );

  root.replaceChildren(
    buildTopologyCard(st, store.connectData, { onSelectTab: actions.onSelectTab }),
    overviewCard,
  );
}
