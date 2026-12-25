// Live 4-stage architectural schematic topology map for the Overview tab.
import { el, pill, pillDot, sectionCard } from "./dom.js";
import { icon, svgEl } from "./icons.js";
import { formatTerminalBackend } from "./state.js";

function flowLink(mode = "active") {
  const svg = svgEl(
    "svg",
    { viewBox: "0 0 40 28", "aria-hidden": "true" },
    svgEl("path", { class: "topo-link-track", d: "M 2 14 L 34 14" }),
    svgEl("path", { class: "topo-link-flow", d: "M 2 14 L 34 14" }),
    svgEl("polygon", { class: "topo-link-arrow", points: "31,9.5 39,14 31,18.5" }),
  );
  return el("div", `topo-link ${mode}`, svg);
}

function topoNode({ stage, title, iconName, badge, metric, sub, extra = [], variant = "", onClick } = {}) {
  const cls = ["topo-node", variant, onClick ? "clickable" : ""].filter(Boolean).join(" ");
  const attrs = onClick ? { class: cls, role: "button", tabindex: "0", onClick } : { class: cls };
  if (onClick) {
    attrs.onKeydown = (e) => {
      if (e.key === "Enter" || e.key === " ") {
        e.preventDefault();
        onClick(e);
      }
    };
  }
  return el(
    "div",
    attrs,
    stage || badge
      ? el("div", "topo-stage-row", stage ? el("span", "topo-stage-tag", stage) : el("span"), badge || null)
      : null,
    el(
      "div",
      "topo-node-head",
      el("span", "topo-node-title", el("span", "topo-node-icon", icon(iconName, "ico")), title),
    ),
    metric !== undefined ? el("div", "topo-node-metric", String(metric)) : null,
    sub ? el("div", "topo-node-sub", sub) : null,
    ...extra,
  );
}

export function buildTopologyCard(state, connectData, { onSelectTab } = {}) {
  const clients = state?.clients || [];
  const activeClients = clients.filter((c) => !c.revoked).length;
  const binAvail = Boolean(state?.connect_binary_available ?? connectData?.binary_available);
  const snap = state?.connect || connectData?.status || null;
  const eps = Array.isArray(snap?.endpoints) ? snap.endpoints : [];
  const connectedEps = eps.filter((e) => e.state === "connected" || e.state === "listening");
  const tunnelOnline = Boolean(snap && !snap.stale && connectedEps.length > 0);

  let tunnelBadge = pill("本机直连");
  let tunnelVariant = "";
  let tunnelSub = "未启用远端连接器";
  if (!binAvail) {
    tunnelBadge = pill("未安装", "warn");
    tunnelVariant = "warn";
    tunnelSub = "未发现 reach-connect";
  } else if (snap?.stale) {
    tunnelBadge = pill(`过期 ${snap.age_secs}s`, "warn");
    tunnelVariant = "warn";
    tunnelSub = `PID ${snap.pid} · 状态快照未刷新`;
  } else if (tunnelOnline) {
    tunnelBadge = pillDot(`${connectedEps.length}/${eps.length} 在线`, "ok", true);
    tunnelVariant = "online";
    tunnelSub = `PID ${snap.pid} → ${snap.target || state?.listen || "--"}`;
  } else if (snap) {
    tunnelBadge = pill("待连接", "warn");
    tunnelVariant = "warn";
    tunnelSub = `PID ${snap.pid} · 0/${eps.length} 端点在线`;
  }

  const epChips = eps.slice(0, 3).map((ep) => {
    const up = ep.state === "connected" || ep.state === "listening";
    const tone = up ? "ok" : ep.state === "error" || ep.state === "failed" ? "err" : "warn";
    return el(
      "div",
      "topo-ep-chip",
      el("span", {}, `${ep.name || "--"} (${ep.kind || "--"})`),
      pillDot(ep.state || "--", tone, up),
    );
  });
  if (eps.length > 3) {
    epChips.push(el("div", "topo-node-sub", `+ 其余 ${eps.length - 3} 个端点`));
  }

  const flow = el(
    "div",
    "topo-canvas",
    el(
      "div",
      "topo-flow",
      topoNode({
        stage: "01 · CLIENT",
        title: "AI 客户端",
        iconName: "key",
        badge: activeClients > 0 ? pillDot("已授权", "ok", false) : pill("未签发"),
        metric: `${activeClients} 密钥`,
        sub: `共 ${clients.length} 条凭证 · 点击管理`,
        variant: activeClients > 0 ? "online" : "",
        onClick: () => onSelectTab?.("credentials"),
      }),
      flowLink(tunnelOnline ? "online" : activeClients > 0 ? "active" : "idle"),
      topoNode({
        stage: "02 · TUNNEL",
        title: "连接器隧道",
        iconName: "tunnel",
        badge: tunnelBadge,
        metric: eps.length > 0 ? `${connectedEps.length} / ${eps.length}` : "Local",
        sub: tunnelSub,
        extra: epChips.length > 0 ? [el("div", "topo-ep-list", ...epChips)] : [],
        variant: tunnelVariant,
        onClick: () => onSelectTab?.("connect"),
      }),
      flowLink(tunnelOnline ? "online" : "active"),
      topoNode({
        stage: "03 · CORE",
        title: "Reach Core",
        iconName: "server",
        badge: pillDot(`v${state?.version || "--"}`, "ok", true),
        metric: state?.listen || "--",
        sub: `${state?.effective_mode || state?.server_mode || "--"} · ${state?.effective_surface || state?.tool_surface || "--"} · ${state?.active_cells ?? 0} Cell`,
        variant: "core",
      }),
      flowLink("online"),
      topoNode({
        stage: "04 · HOST",
        title: state?.host_label || "本机节点",
        iconName: "cpu",
        badge: pill(state?.shell || "--", "accent"),
        metric: `${state?.active_tasks ?? 0} 任务 · ${state?.active_terminals ?? 0} 终端`,
        sub: `${state?.os || "--"} · ${formatTerminalBackend(state?.terminal_backend)}`,
        onClick: () => onSelectTab?.("runtime"),
      }),
    ),
  );

  return sectionCard(
    "实时链路拓扑",
    "从 AI 客户端接入到本机执行平面的实时状态；点击节点可直达对应管理页。",
    [tunnelOnline ? pillDot("远端隧道活跃", "ok", true) : pill("本机回环模式", "accent")],
    [flow],
  );
}
