// Live 4-stage architectural schematic topology map for the Overview tab.
import { el, pill, pillDot, sectionCard } from "./dom.js";
import { icon, svgEl } from "./icons.js";
import { t } from "./i18n.js";
import { formatTerminalBackend, isEndpointOnline } from "./state.js";

function flowLink(mode = "active") {
  const svg = svgEl(
    "svg",
    { viewBox: "0 0 40 24", "aria-hidden": "true" },
    svgEl("path", { class: "topo-link-track", d: "M 2 12 L 32 12" }),
    svgEl("path", { class: "topo-link-flow", d: "M 2 12 L 32 12" }),
    svgEl("polygon", { class: "topo-link-arrow", points: "30,8.2 38,12 30,15.8" }),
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
      el("span", "topo-node-title", el("span", "topo-node-icon", icon(iconName, "ico")), el("span", "topo-node-name", title)),
      onClick ? el("span", "topo-node-jump", icon("arrowUpRight", "ico")) : null,
    ),
    el(
      "div",
      "topo-node-body",
      metric !== undefined ? el("div", "topo-node-metric", String(metric)) : null,
      sub ? el("div", "topo-node-sub", sub) : null,
    ),
    ...extra,
  );
}

export function buildTopologyCard(state, connectData, { onSelectTab } = {}) {
  const clients = state?.clients || [];
  const activeClients = clients.filter((c) => !c.revoked).length;
  const binAvail = Boolean(state?.connect_binary_available ?? connectData?.binary_available);
  const snap = state?.connect || connectData?.status || null;
  const eps = Array.isArray(snap?.endpoints) ? snap.endpoints : [];
  const connectedEps = eps.filter(isEndpointOnline);
  const tunnelOnline = Boolean(snap && !snap.stale && connectedEps.length > 0);

  let tunnelBadge = pill(t("本机直连"));
  let tunnelVariant = "";
  let tunnelSub = t("未启用远端连接器");
  if (!binAvail) {
    tunnelBadge = pill(t("未安装"), "warn");
    tunnelVariant = "warn";
    tunnelSub = t("未发现 reach-connect");
  } else if (snap?.stale) {
    tunnelBadge = pill(t("过期 {n}s", { n: snap.age_secs }), "warn");
    tunnelVariant = "warn";
    tunnelSub = t("PID {pid} · 状态快照未刷新", { pid: snap.pid });
  } else if (tunnelOnline) {
    tunnelBadge = pillDot(t("{c}/{t} 在线", { c: connectedEps.length, t: eps.length }), "ok", true);
    tunnelVariant = "online";
    tunnelSub = `PID ${snap.pid} → ${snap.target || state?.listen || "--"}`;
  } else if (snap) {
    tunnelBadge = pill(t("待连接"), "warn");
    tunnelVariant = "warn";
    tunnelSub = t("PID {pid} · 0/{total} 端点在线", { pid: snap.pid, total: eps.length });
  }

  const epChips = eps.slice(0, 3).map((ep) => {
    const up = isEndpointOnline(ep);
    const tone = up ? "ok" : ep.state === "error" || ep.state === "failed" ? "err" : "warn";
    return el(
      "div",
      "topo-ep-chip",
      el("span", {}, `${ep.name || "--"} (${ep.kind || "--"})`),
      pillDot(ep.state || "--", tone, up),
    );
  });
  if (eps.length > 3) {
    epChips.push(el("div", "topo-node-sub", t("+ 其余 {n} 个端点", { n: eps.length - 3 })));
  }

  const flow = el(
    "div",
    "topo-canvas",
    el(
      "div",
      "topo-flow",
      topoNode({
        stage: "01 · CLIENT",
        title: t("AI 客户端"),
        iconName: "key",
        badge: activeClients > 0 ? pillDot(t("已授权"), "ok", false) : pill(t("未签发")),
        metric: t("{n} 密钥", { n: activeClients }),
        sub: t("共 {n} 条凭证 · 点击管理", { n: clients.length }),
        variant: activeClients > 0 ? "online" : "",
        onClick: () => onSelectTab?.("credentials"),
      }),
      flowLink(tunnelOnline ? "online" : activeClients > 0 ? "active" : "idle"),
      topoNode({
        stage: "02 · TUNNEL",
        title: t("连接器隧道"),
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
        title: state?.host_label || t("本机节点"),
        iconName: "cpu",
        badge: pill(state?.shell || "--", "accent"),
        metric: t("{a} 任务 · {b} 终端", { a: state?.active_tasks ?? 0, b: state?.active_terminals ?? 0 }),
        sub: `${state?.os || "--"} · ${formatTerminalBackend(state?.terminal_backend)}`,
        onClick: () => onSelectTab?.("runtime", { subView: "live" }),
      }),
    ),
  );

  return sectionCard(
    t("实时链路拓扑"),
    t("从 AI 客户端接入到本机执行平面的实时状态；点击节点可直达对应管理页。"),
    [tunnelOnline ? pillDot(t("远端隧道活跃"), "ok", true) : pill(t("本机回环模式"), "accent")],
    [flow],
  );
}
