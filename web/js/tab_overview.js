// Tab 1: Overview — Sculpted Bento KPIs, architectural topology canvas, and dual environment/tunnel cards.
import { $, button, confirmAction, copyText, el, pill, pillDot, sectionCard, statCard } from "./dom.js";
import { t } from "./i18n.js";
import { formatTerminalBackend, isEndpointOnline, store } from "./state.js";
import { buildTopologyCard } from "./topology.js";

let lastOverviewSig = "";

function overviewSignature(st, connectData) {
  const clients = st.clients || [];
  const snap = st.connect || null;
  const cStatus = connectData?.status || null;
  return JSON.stringify({
    version: st.version || "",
    os: st.os || "",
    shell: st.shell || "",
    host: st.host_label || "",
    home: st.home_dir || "",
    cwd: st.default_cwd || "",
    listen: st.listen || "",
    admin: st.admin_listen || "",
    mcp: st.local_mcp || "",
    mode: st.effective_mode || st.server_mode || "",
    surface: st.effective_surface || st.tool_surface || "",
    js: st.js_engine || "",
    bin: Boolean(st.connect_binary_available),
    cells: st.active_cells ?? 0,
    tasks: st.active_tasks ?? 0,
    terminals: st.active_terminals ?? 0,
    ledger: [st.ledger?.tasks ?? 0, st.ledger?.tasks_limit ?? 0],
    terminal_backend: formatTerminalBackend(st.terminal_backend),
    clients: clients.map((c) => [c.id, Boolean(c.revoked)]),
    connect: snap
      ? {
          pid: snap.pid ?? null,
          stale: Boolean(snap.stale),
          age: snap.age_secs ?? null,
          target: snap.target || "",
          endpoints: (snap.endpoints || []).map((e) => [e.name || "", e.kind || "", e.state || ""]),
        }
      : null,
    connect_status: cStatus
      ? {
          pid: cStatus.pid ?? null,
          stale: Boolean(cStatus.stale),
          age: cStatus.age_secs ?? null,
          target: cStatus.target || "",
          endpoints: (cStatus.endpoints || []).map((e) => [e.name || "", e.kind || "", e.state || ""]),
        }
      : null,
    connectDataBin: connectData ? Boolean(connectData.binary_available) : null,
  });
}

function summarizeConnect(state, connectData) {
  const snap = state?.connect || connectData?.status || null;
  const binAvail = Boolean(state?.connect_binary_available ?? connectData?.binary_available);
  if (!binAvail) {
    return { badge: pill(t("未检测到 reach-connect"), "warn"), detail: t("未在同级目录或 PATH 中发现 reach-connect 可执行文件") };
  }
  if (!snap) {
    return { badge: pill(t("未运行 / 无快照"), "warn"), detail: t("尚未启动远端连接器守护进程或未生成状态快照") };
  }
  const eps = Array.isArray(snap.endpoints) ? snap.endpoints : [];
  const connected = eps.filter(isEndpointOnline).length;
  if (snap.stale) {
    return { badge: pill(t("快照过期 ({n}s)", { n: snap.age_secs }), "warn"), detail: t("PID {pid} · {connected}/{total} 端点在线", { pid: snap.pid, connected, total: eps.length }) };
  }
  const tone = connected > 0 ? "ok" : eps.length > 0 ? "warn" : "";
  return {
    badge: pillDot(t("在线 · {connected}/{total} 端点", { connected, total: eps.length }), tone, connected > 0),
    detail: t("守护进程 PID {pid} · 转发目标 {target}", { pid: snap.pid, target: snap.target || "--" }),
  };
}

function kvCopyRow(label, value, copyMsg) {
  return [
    el("dt", {}, label),
    el(
      "dd",
      {},
      el("span", { class: "kv-val", title: value || "" }, value || "--"),
      value ? button(t("复制"), "text-button", () => copyText(value, copyMsg), { iconName: "copy" }) : null,
    ),
  ];
}

export function renderOverviewTab(actions = {}, { fromPoll = false } = {}) {
  const root = $("panel-overview");
  if (!root) return;
  const st = store.state;
  if (!st) {
    lastOverviewSig = "";
    root.replaceChildren(sectionCard(t("概览"), t("正在同步 Reach Core 运行状态..."), [], []));
    return;
  }
  const sig = overviewSignature(st, store.connectData);
  if (fromPoll && sig === lastOverviewSig && root.children?.length) return;
  lastOverviewSig = sig;

  const activeClients = (st.clients || []).filter((c) => !c.revoked).length;
  const connSummary = summarizeConnect(st, store.connectData);

  const heroStats = el(
    "div",
    "grid-4 mb-18",
    statCard(t("有效客户端密钥"), activeClients, t("总计 {n} 条凭证", { n: (st.clients || []).length }), {
      iconName: "key",
      tone: "ok",
      onClick: () => actions.onSelectTab?.("credentials"),
    }),
    statCard(t("活跃 Cell 会话"), st.active_cells ?? 0, t("JS 引擎：{x}", { x: st.js_engine || "--" }), {
      iconName: "code",
      tone: "",
      onClick: () => actions.onSelectTab?.("settings"),
    }),
    statCard(t("活跃任务"), st.active_tasks ?? 0, t("账本 {a}/{b}", { a: st.ledger?.tasks ?? 0, b: st.ledger?.tasks_limit ?? 0 }), {
      iconName: "activity",
      tone: "cyan",
      onClick: () => actions.onSelectTab?.("runtime"),
    }),
    statCard(t("活跃持久终端"), st.active_terminals ?? 0, t("后端：{x}", { x: formatTerminalBackend(st.terminal_backend) }), {
      iconName: "terminal",
      tone: "warn",
      onClick: () => actions.onSelectTab?.("runtime"),
    }),
  );

  const coreActions = [
    button(t("刷新"), "quiet btn-sm", () => actions.onRefresh?.(), { id: "overview-refresh-btn", iconName: "refresh" }),
    button(t("重启 Core"), "primary btn-sm", async () => {
      const ok = await confirmAction({
        title: t("重启 Reach Core"),
        message: t("重启后当前管理页会话将立即失效，已连接的活跃终端或运行中任务也会中断，确认继续？"),
        confirmLabel: t("确认重启"),
        danger: true,
      });
      if (ok) actions.onRestartCore?.();
    }, { id: "overview-restart-core-btn", disabled: store.restarting, iconName: "power" }),
  ];

  const connectActions = [
    button(t("启动"), "quiet btn-sm", () => actions.onConnectAction?.("start"), {
      disabled: !st.connect_binary_available,
      iconName: "play",
    }),
    button(t("重启"), "quiet btn-sm", () => actions.onConnectAction?.("restart"), {
      disabled: !st.connect_binary_available,
      iconName: "rotate",
    }),
    button(t("停止"), "danger btn-sm", async () => {
      const ok = await confirmAction({
        title: t("停止连接器隧道"),
        message: t("停止 reach-connect 将断开所有远端 SSH / TLS / Relay 转发端点，确定继续？"),
        confirmLabel: t("停止隧道"),
        danger: true,
      });
      if (ok) actions.onConnectAction?.("stop");
    }, { disabled: !st.connect_binary_available, iconName: "stop" }),
  ];

  const coreEnvCard = sectionCard(
    t("Reach Core 运行环境"),
    t("本机执行引擎规格与监听配置。"),
    coreActions,
    [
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
        ...kvCopyRow("REACH_HOME", st.home_dir, t("已复制 REACH_HOME")),
        ...kvCopyRow(t("默认目录"), st.default_cwd, t("已复制默认目录")),
        el("dt", {}, t("监听端口")),
        el("dd", {}, el("span", "kv-val", `MCP ${st.listen || "--"} · Admin ${st.admin_listen || "--"}`)),
      ),
    ],
  );

  const mcpTunnelCard = sectionCard(
    t("MCP 接入与隧道控制"),
    t("Streamable HTTP 入口与连接器启停。"),
    connectActions,
    [
      el(
        "div",
        "stack",
        el(
          "div",
          "spotlight-box",
          el("code", { id: "overview-mcp-url", class: "spotlight-code" }, st.local_mcp || "--"),
          el(
            "div",
            "spotlight-actions",
            button(t("复制地址"), "term-btn", () => copyText(st.local_mcp || "", t("已复制 MCP 地址")), { iconName: "copy" }),
            actions.onOpenMcpTemplate
              ? button(t("连接模板"), "term-btn", () => actions.onOpenMcpTemplate({ token: "<YOUR_TOKEN>" }), { iconName: "code" })
              : null,
          ),
        ),
        el("div", "pill-list", connSummary.badge, pill(t("主机标签: {x}", { x: st.host_label || "--" }), "cyan")),
        el("div", "muted small", connSummary.detail),
      ),
    ],
  );

  root.replaceChildren(
    heroStats,
    buildTopologyCard(st, store.connectData, { onSelectTab: actions.onSelectTab }),
    el("div", "grid-2", coreEnvCard, mcpTunnelCard),
  );
}
