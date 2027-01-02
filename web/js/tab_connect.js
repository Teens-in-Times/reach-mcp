// Tab 3: Connect — Live endpoint status, Gateway node governance, visual connect.json cards, and Keygen studio.
import {
  bumpGatewayPeerLeaseEpoch,
  defaultEndpointTemplate,
  openEndpointModal,
  removeEndpointFromConfig,
  setGatewayDefaultPeer,
  setGatewayPeerPolicy,
  upsertEndpointInConfig,
} from "./connect_editor.js";
import { $, button, confirmAction, copyText, dataTable, el, emptyBox, pill, pillDot, sectionCard, segBar, showToast } from "./dom.js";
import { getLocale, t } from "./i18n.js";
import { MCP_CLIENTS, generateMcpConfig } from "./mcp_templates.js";
import { store } from "./state.js";

export {
  bumpGatewayPeerLeaseEpoch,
  defaultEndpointTemplate,
  removeEndpointFromConfig,
  setGatewayDefaultPeer,
  setGatewayPeerPolicy,
  upsertEndpointInConfig,
};

function stateTone(state) {
  if (state === "connected" || state === "listening") return "ok";
  if (state === "connecting" || state === "reconnecting") return "warn";
  if (state === "error" || state === "failed") return "err";
  return "";
}

function kindTone(kind) {
  if (kind === "ssh") return "ok";
  if (kind === "tls" || kind === "gateway") return "cyan";
  if (kind === "proxy") return "warn";
  return "accent";
}

function summarizeEndpoint(ep) {
  const parts = [];
  if (ep.kind === "ssh") {
    if (ep.host) parts.push(["alias", ep.host]);
    if (ep.hostname) parts.push(["host", ep.hostname]);
    if (ep.remote_port != null) parts.push(["remote", `:${ep.remote_port}`]);
  } else if (ep.kind === "tls") {
    if (ep.listen) parts.push(["listen", ep.listen]);
    if (ep.mtls) parts.push(["mTLS", ep.mtls]);
  } else if (ep.kind === "relay") {
    if (ep.relay_host) parts.push(["relay", `${ep.relay_host}:${ep.relay_port ?? 443}`]);
    if (ep.sni_label) parts.push(["sni", ep.sni_label]);
    if (ep.transport) parts.push(["proto", ep.transport]);
  } else if (ep.kind === "proxy") {
    if (ep.listen) parts.push(["listen", ep.listen]);
    if (ep.relay_host) parts.push(["relay", `${ep.relay_host}:${ep.relay_port ?? 443}`]);
    if (ep.sni) parts.push(["sni", ep.sni]);
  } else if (ep.kind === "gateway") {
    if (ep.listen) parts.push(["listen", ep.listen]);
    parts.push(["peers", String(Array.isArray(ep.peers) ? ep.peers.length : 0)]);
    if (ep.default_peer) parts.push(["default", ep.default_peer]);
    if (ep.fleet?.enabled) parts.push(["fleet", `${ep.fleet.mode || "auto_default"}/${ep.fleet.surface || "split"}`]);
    if (ep.auth_token_file) parts.push(["auth", ep.auth_token_file]);
  }
  if (ep.proxy) parts.push(["proxy", ep.proxy]);
  if (ep.target) parts.push(["target", ep.target]);
  return parts;
}

function buildHealthFact(label, val, tone = "") {
  return el(
    "span",
    "connect-health-fact",
    el("span", "connect-health-k", label),
    el("code", tone ? `connect-health-v ${tone}` : "connect-health-v", val),
  );
}

function renderStatusTable(snap, { binAvail = true, endpoints = [], target = "" } = {}) {
  const snapEps = Array.isArray(snap?.endpoints) ? snap.endpoints : [];
  const onlineCount = snapEps.filter((e) => e.state === "connected" || e.state === "listening").length;
  const resolvedTarget = snap?.target || target || store.state?.listen || "--";

  let statusBadge;
  if (!binAvail) {
    statusBadge = pill(t("未检测到二进制"), "warn");
  } else if (!snap) {
    statusBadge = pill(t("守护进程未运行"), "");
  } else if (snap.stale) {
    statusBadge = pill(t("快照过期 ({n}s)", { n: snap.age_secs }), "warn");
  } else {
    statusBadge = pillDot(
      t("运行中 · {a}/{b} 在线", { a: onlineCount, b: snapEps.length }),
      onlineCount > 0 ? "ok" : "warn",
      onlineCount > 0,
    );
  }

  const facts = [
    buildHealthFact(t("二进制"), binAvail ? t("可用") : t("未安装"), binAvail ? "ok" : "warn"),
    buildHealthFact(t("已配置端点"), t("{n} 个", { n: endpoints.length })),
    buildHealthFact(t("转发目标"), resolvedTarget),
  ];
  if (snap?.pid != null) {
    facts.push(buildHealthFact("PID", String(snap.pid)));
  }

  const idleHint =
    snapEps.length === 0
      ? el(
          "span",
          "connect-health-hint",
          binAvail ? t("点击右上角“启动”拉起远端隧道守护进程") : t("请安装 reach-connect 后重试"),
        )
      : null;

  const healthStrip = el(
    "div",
    "connect-health-strip",
    el("div", "connect-health-main", statusBadge, el("div", "connect-health-facts", ...facts)),
    idleHint,
  );

  if (snapEps.length === 0) {
    return healthStrip;
  }

  const rows = snapEps.map((ep) => {
    const tone = stateTone(ep.state);
    return el(
      "tr",
      {},
      el("td", {}, el("strong", {}, ep.name || "--")),
      el("td", {}, pill((ep.kind || "--").toUpperCase(), kindTone(ep.kind))),
      el("td", {}, pillDot(ep.state || "--", tone, tone === "ok")),
      el("td", {}, el("code", "small", ep.detail || snap.target || "--")),
      el("td", "num", String(ep.reconnects ?? 0)),
      el("td", {}, snap.stale ? pill(t("过期 {n}s", { n: snap.age_secs }), "warn") : pillDot(t("实时"), "ok", false)),
    );
  });
  return el("div", "stack", healthStrip, dataTable([t("名称"), t("协议"), t("状态"), t("地址 / 详情"), t("重连次数"), t("新鲜度")], rows));
}

function buildKeygenSection(actions, binAvail) {
  const kg = store.keygen;
  let kind = kg.kind === "self_signed" ? "self_signed" : "ed25519";
  const resultBox = el("div", { id: "keygen-result", class: "keygen-result", hidden: true });
  const nameInput = el("input", {
    id: "keygen-name",
    placeholder: "node-1",
    maxlength: "48",
    value: kg.name || "",
    onInput: (e) => { kg.name = e.target.value; },
  });
  const sanInput = el("input", {
    id: "keygen-san",
    placeholder: "node-1.reach.internal",
    value: kg.san || "",
    onInput: (e) => { kg.san = e.target.value; },
  });
  const daysInput = el("input", {
    id: "keygen-days",
    type: "number",
    value: kg.days || "3650",
    min: "1",
    max: "36500",
    onInput: (e) => { kg.days = e.target.value; },
  });
  const forceInput = el("input", {
    id: "keygen-force",
    type: "checkbox",
    checked: Boolean(kg.force),
    onChange: (e) => { kg.force = Boolean(e.target.checked); },
  });
  const sanWrap = el("div", { class: "field", hidden: kind !== "self_signed" }, el("label", { for: "keygen-san" }, t("SAN 域名")), sanInput);
  const daysWrap = el("div", { class: "field", hidden: kind !== "self_signed" }, el("label", { for: "keygen-days" }, t("有效天数")), daysInput);
  const extraGrid = el("div", { class: "keygen-extra-grid", hidden: kind !== "self_signed" }, sanWrap, daysWrap);

  const renderKeygenResult = (res) => {
    if (!res) {
      resultBox.hidden = true;
      resultBox.replaceChildren();
      return;
    }
    const copyVal = res.tenants_snippet || res.spki_sha256 || "";
    resultBox.replaceChildren(
      el(
        "div",
        "code-frame",
        el(
          "div",
          "code-frame-head",
          el("strong", {}, t("已生成 {kind} ({name})", { kind: res.kind, name: res.name })),
          copyVal ? button(t("一键复制摘要"), "term-btn", () => copyText(copyVal), { iconName: "copy" }) : null,
        ),
        el("pre", "code-block", JSON.stringify(res, null, 2)),
      ),
    );
    resultBox.hidden = false;
  };
  renderKeygenResult(kg.lastResult);

  const kindBar = segBar(
    [
      { id: "ed25519", label: t("Ed25519 密钥对") },
      { id: "self_signed", label: t("Self-Signed X.509 证书") },
    ],
    kind,
    (next) => {
      kind = next;
      kg.kind = next;
      sanWrap.hidden = kind !== "self_signed";
      daysWrap.hidden = kind !== "self_signed";
      extraGrid.hidden = kind !== "self_signed";
    },
  );

  const runBtn = button(
    t("生成密钥 / 证书"),
    "primary btn-sm",
    async () => {
      if (runBtn.disabled) return;
      const epoch = store.authEpoch;
      runBtn.dataset.busy = "1";
      runBtn.disabled = true;
      try {
        const body = { kind, name: nameInput.value.trim(), force: forceInput.checked };
        if (kind === "self_signed") {
          body.san = sanInput.value.trim();
          body.days = Number(daysInput.value || 3650);
        }
        const res = await actions.onKeygen?.(body);
        if (!res || epoch !== store.authEpoch) return;
        kg.lastResult = res;
        renderKeygenResult(res);
      } catch (err) {
        if (epoch === store.authEpoch) showToast(err.message || t("生成失败"), "err");
      } finally {
        delete runBtn.dataset.busy;
        const liveAvail = runBtn.dataset.binAvail !== undefined ? runBtn.dataset.binAvail === "1" : Boolean(binAvail);
        runBtn.disabled = !liveAvail;
      }
    },
    { id: "keygen-submit-btn", disabled: !binAvail, iconName: "shield" },
  );

  return sectionCard(
    t("密钥与自签名证书生成 (Keygen)"),
    t("密钥仅写入 <REACH_HOME>/keys/，HTTP 响应绝不回显私钥内容。"),
    [kindBar],
    [
      el(
        "div",
        "keygen-studio",
        el(
          "div",
          "keygen-primary-grid",
          el("div", "field", el("label", { for: "keygen-name" }, t("名称标识（字母/数字开头，支持 _ 与 -）")), nameInput),
          el("div", "upgrade-check-wrap", el("label", "checkbox-row", forceInput, el("span", {}, t("允许覆盖已有同名文件 (force)")))),
        ),
        extraGrid,
        el(
          "div",
          "keygen-action-bar",
          runBtn,
          el("span", "keygen-path-hint", t("输出目录："), el("code", {}, "<REACH_HOME>/keys/")),
        ),
      ),
      resultBox,
    ],
  );
}

function policyTone(policy) {
  if (policy === "paused") return "err";
  if (policy === "read_only") return "warn";
  return "ok";
}

function circuitTone(state, healthy) {
  if (state === "open") return "err";
  if (state === "half_open") return "warn";
  return healthy === false ? "warn" : "ok";
}

function formatRouteHealthBadge(route) {
  const lbl = route.label || route.kind || "route";
  const cState = route.circuit_state || (route.healthy === false ? "open" : "closed");
  const rtt = route.last_rtt_ms != null ? ` ${route.last_rtt_ms}ms` : "";
  const cdSecs = Number(route.cooldown_secs || 0);
  const cd = cdSecs > 0 ? ` (${Math.ceil(cdSecs)}s)` : "";
  return pill(`${lbl}: ${cState}${rtt}${cd}`, circuitTone(cState, route.healthy));
}

function getGatewayTemplateState(gw) {
  const key = String(gw.name || "gateway").toLowerCase();
  if (!store.gatewayTemplates || typeof store.gatewayTemplates !== "object") {
    store.gatewayTemplates = Object.create(null);
  }
  if (!Object.prototype.hasOwnProperty.call(store.gatewayTemplates, key)) {
    store.gatewayTemplates[key] = {
      mode: gw.fleet?.enabled ? "fleet" : "pinned",
      client: "antigravity",
      peer: gw.default_peer || (Array.isArray(gw.peers) && gw.peers[0]?.name) || "",
    };
  }
  return store.gatewayTemplates[key];
}

function buildGatewayTemplatesBox(gw) {
  const peers = Array.isArray(gw.peers) ? gw.peers : [];
  const tplState = getGatewayTemplateState(gw);
  const mode = tplState.mode === "pinned" ? "pinned" : "fleet";
  const clientId = MCP_CLIENTS.some((c) => c.id === tplState.client) ? tplState.client : "antigravity";
  const defaultPeerName = gw.default_peer || peers[0]?.name || "node";
  const activePeer = peers.some((p) => p.name === tplState.peer) ? tplState.peer : defaultPeerName;

  const listen = gw.listen || "127.0.0.1:42400";
  const baseUrl = `http://${listen}`;
  const preview = el("pre", "code-block");
  const headLabel = el("span", "mono");
  let currentContent = "";

  const updatePreview = (nextMode, nextClient, nextPeer) => {
    const url = nextMode === "fleet" ? `${baseUrl}/fleet/mcp` : `${baseUrl}/peers/${encodeURIComponent(nextPeer || "node")}/mcp`;
    const serverName = nextMode === "fleet" ? "reach-fleet" : `reach-${nextPeer || "node"}`;
    const tokenPlaceholder = gw.auth_token_file ? "<GATEWAY_AUTH_TOKEN>" : "<NODE_TOKEN>";
    const gen = generateMcpConfig(nextClient, { url, serverName, token: tokenPlaceholder });
    currentContent = gen.content;
    headLabel.textContent = `${gen.filename} · ${url}`;
    preview.textContent = gen.content;
  };

  let curMode = mode;
  let curClient = clientId;
  let curPeer = activePeer;
  const peerSelect = el(
    "select",
    {
      id: `gw-tpl-peer-${gw.name || "gw"}`,
      hidden: curMode !== "pinned" || peers.length === 0,
      onChange: (e) => {
        curPeer = e.target.value;
        tplState.peer = curPeer;
        updatePreview(curMode, curClient, curPeer);
      },
    },
    ...(peers.length > 0 ? peers : [{ name: "node" }]).map((p) =>
      el("option", { value: p.name, selected: p.name === curPeer }, p.name),
    ),
  );

  const modeBar = segBar(
    [
      { id: "fleet", label: t("Fleet 单入口 (/fleet/mcp)") },
      { id: "pinned", label: t("单节点直连 (/peers/<node>/mcp)") },
    ],
    curMode,
    (next) => {
      curMode = next;
      tplState.mode = next;
      peerSelect.hidden = curMode !== "pinned" || peers.length === 0;
      updatePreview(curMode, curClient, curPeer);
    },
  );

  const clientBar = segBar(
    MCP_CLIENTS.map((c) => ({ id: c.id, label: c.label })),
    curClient,
    (next) => {
      curClient = next;
      tplState.client = next;
      updatePreview(curMode, curClient, curPeer);
    },
  );

  updatePreview(curMode, curClient, curPeer);

  return el(
    "div",
    "code-frame",
    el(
      "div",
      "code-frame-head",
      headLabel,
      button(t("复制配置"), "term-btn", () => copyText(currentContent, t("已复制 MCP 客户端配置")), { iconName: "copy" }),
    ),
    el("div", "filter-bar", modeBar, peerSelect, clientBar),
    preview,
  );
}

function buildGatewayLiveBlock(cfg, gw, gwIdx, live, saveConfig, canMutate) {
  const livePeers = new Map(
    (live?.status?.peers || []).map((p) => [String(p.name || "").toLowerCase(), p]),
  );
  const peers = Array.isArray(gw.peers) ? gw.peers : [];
  const fleetEnabled = Boolean(gw.fleet?.enabled);
  const busy = Boolean(store.connectSaveInFlight);

  const headerPills = [
    live?.reachable
      ? pillDot(t("网关在线"), "ok", true)
      : pill(live?.error ? t("网关离线 ({err})", { err: live.error }) : t("等待网关探测"), "warn"),
    fleetEnabled
      ? pill(t("Fleet: {mode}/{surface}", { mode: gw.fleet.mode || "auto_default", surface: gw.fleet.surface || "split" }), "cyan")
      : pill(t("Fleet 未启用")),
  ];

  const peerCards =
    peers.length === 0
      ? [emptyBox(t("该网关尚未添加节点。可在终端运行 reach-connect peer add <ticket> 导入。"))]
      : peers.map((peer) => {
          const pName = peer.name || "peer";
          const isDefault = String(gw.default_peer || "").toLowerCase() === pName.toLowerCase();
          const policy = peer.policy || "full";
          const epoch = Number(peer.lease_epoch || 0);
          const livePeer = livePeers.get(pName.toLowerCase()) || null;
          const liveRoutes = Array.isArray(livePeer?.routes) ? livePeer.routes : [];
          const canReadOnly = Boolean(gw.auth_token_file && peer.read_only_token_file);

          const metaNodes = [];
          if (peer.description) metaNodes.push(el("span", "meta-tag", peer.description));
          if (liveRoutes.length > 0) {
            for (const r of liveRoutes) metaNodes.push(formatRouteHealthBadge(r));
          } else {
            const routeCount = Array.isArray(peer.routes) && peer.routes.length > 0 ? peer.routes.length : 1;
            metaNodes.push(el("span", "meta-tag", t("{n} 条路由", { n: routeCount })));
          }
          if (epoch > 0) metaNodes.push(pill(`epoch=${epoch}`, "accent"));

          const actionBtns = [
            button(
              isDefault ? t("当前默认") : t("设为默认"),
              isDefault ? "quiet btn-sm" : "primary btn-sm",
              () => saveConfig(setGatewayDefaultPeer(cfg, gwIdx, pName)),
              { disabled: !canMutate || busy || isDefault },
            ),
            button(
              "Full",
              policy === "full" ? "primary btn-sm" : "quiet btn-sm",
              () => saveConfig(setGatewayPeerPolicy(cfg, gwIdx, pName, "full")),
              { disabled: !canMutate || busy || policy === "full" },
            ),
            button(
              t("只读"),
              policy === "read_only" ? "primary btn-sm" : "quiet btn-sm",
              () => saveConfig(setGatewayPeerPolicy(cfg, gwIdx, pName, "read_only")),
              {
                disabled: !canMutate || busy || !canReadOnly || policy === "read_only",
                title: canReadOnly ? t("切换为只读策略") : t("需同时配置 auth_token_file 与 read_only_token_file"),
              },
            ),
            button(
              t("暂停"),
              policy === "paused" ? "danger btn-sm" : "quiet btn-sm",
              () => saveConfig(setGatewayPeerPolicy(cfg, gwIdx, pName, "paused")),
              { disabled: !canMutate || busy || policy === "paused" },
            ),
            button(
              t("吊销租约"),
              "danger btn-sm",
              async () => {
                const ok = await confirmAction({
                  title: t("吊销节点租约：{name}", { name: pName }),
                  message: t("将把 {name} 的 lease_epoch 递增至 {next} 并热重载网关，所有持有该节点旧租约的 AI 会话需重新 SelectNode。", { name: pName, next: epoch + 1 }),
                  confirmLabel: t("立即吊销"),
                  danger: true,
                });
                if (ok) saveConfig(bumpGatewayPeerLeaseEpoch(cfg, gwIdx, pName));
              },
              { disabled: !canMutate || busy },
            ),
          ];

          return el(
            "div",
            `row-card tone-${policyTone(policy)}`,
            el(
              "div",
              "row-main",
              el(
                "div",
                "row-title",
                el("strong", {}, pName),
                isDefault ? pill(t("默认节点"), "cyan") : null,
                pill(policy, policyTone(policy)),
              ),
              el("div", "row-meta", ...metaNodes),
            ),
            el("div", "row-actions", ...actionBtns),
          );
        });

  return [
    el("div", "pill-list", el("strong", {}, `${gw.name} (${gw.listen || "--"})`), ...headerPills),
    ...peerCards,
  ];
}

function buildGatewayGovernanceSection(cfg, endpoints, saveConfig, { binAvail, editable }) {
  const gwEntries = endpoints
    .map((ep, idx) => ({ ep, idx }))
    .filter(({ ep }) => ep?.kind === "gateway");
  if (gwEntries.length === 0) return null;

  const liveMap = new Map(
    (store.gatewayStatus?.gateways || []).map((g) => [String(g.name || "").toLowerCase(), g]),
  );
  const canMutate = Boolean(binAvail && editable);

  const blocks = gwEntries.map(({ ep: gw, idx: gwIdx }) => {
    const live = liveMap.get(String(gw.name || "").toLowerCase()) || null;
    return el(
      "div",
      "stack",
      el("div", { id: `connect-gateway-live-${gwIdx}`, class: "stack" }, ...buildGatewayLiveBlock(cfg, gw, gwIdx, live, saveConfig, canMutate)),
      buildGatewayTemplatesBox(gw),
    );
  });

  return sectionCard(
    t("Gateway 节点治理与客户端模板"),
    t("实时查看多路由 RTT 与熔断器状态，一键切换默认节点、策略权限（Full / Read-Only / Paused）或吊销 Fleet 租约并热重载。"),
    [],
    blocks,
  );
}

export function renderConnectTab(actions = {}, { fromPoll = false, force = false } = {}) {
  const root = $("panel-connect");
  if (!root) return;
  const cd = store.connectData || null;
  const loaded = Boolean(cd);
  const configBroken = loaded && cd.config == null && cd.config_exists === true;
  const editable = loaded && !configBroken;
  const binAvail = Boolean(cd?.binary_available ?? store.state?.connect_binary_available);
  const snap = store.state?.connect || cd?.status || null;
  const cfg = cd?.config || { target: store.state?.listen || "127.0.0.1:42373", endpoints: [] };
  const endpoints = Array.isArray(cfg.endpoints) ? cfg.endpoints : [];

  const saveConfig = async (nextCfg) => {
    if (!editable) {
      showToast(t("connect.json 尚未加载完成，请稍后重试"), "err");
      return false;
    }
    if (store.connectSaveInFlight) return false;
    const epoch = store.authEpoch;
    store.connectSaveInFlight = true;
    try {
      const res = await actions.onSaveConnectConfig?.(nextCfg);
      if (epoch !== store.authEpoch || !res) return false;
      showToast(res?.reloaded ? t("connect.json 已保存并热重载") : t("connect.json 已校验并保存"), "ok");
      return true;
    } catch (err) {
      if (epoch === store.authEpoch) showToast(err.message || t("保存 connect.json 失败"), "err");
      return false;
    } finally {
      if (epoch === store.authEpoch) store.connectSaveInFlight = false;
    }
  };

  const statusCtx = { binAvail, endpoints, target: cfg.target };
  if (fromPoll && $("connect-status-table-wrap")) {
    $("connect-status-table-wrap").replaceChildren(renderStatusTable(snap, statusCtx));
    // Update only live gateway peer health blocks on 5s polls, preserving MCP template <select>/selection.
    const liveMap = new Map(
      (store.gatewayStatus?.gateways || []).map((g) => [String(g.name || "").toLowerCase(), g]),
    );
    const canMutate = Boolean(binAvail && editable);
    endpoints.forEach((ep, idx) => {
      if (ep?.kind !== "gateway") return;
      const liveWrap = $(`connect-gateway-live-${idx}`);
      if (liveWrap) {
        const live = liveMap.get(String(ep.name || "").toLowerCase()) || null;
        liveWrap.replaceChildren(...buildGatewayLiveBlock(cfg, ep, idx, live, saveConfig, canMutate));
      }
    });
    return;
  }

  const statusCard = sectionCard(
    t("连接器隧道状态"),
    binAvail ? t("管理 reach-connect 守护进程并实时监控各隧道端点状态。") : t("未检测到 reach-connect 可执行文件（已禁用写入与启停）。"),
    [
      button(t("启动"), "quiet btn-sm", () => actions.onConnectAction?.("start"), { disabled: !binAvail, iconName: "play" }),
      button(t("重启"), "quiet btn-sm", () => actions.onConnectAction?.("restart"), { disabled: !binAvail, iconName: "rotate" }),
      button(t("停止"), "danger danger-quiet btn-sm", async () => {
        const ok = await confirmAction({
          title: t("停止 reach-connect"),
          message: t("确定停止连接器进程？正在使用的远端隧道连接将被中断。"),
          confirmLabel: t("确认停止"),
          danger: true,
        });
        if (ok) actions.onConnectAction?.("stop");
      }, { disabled: !binAvail, iconName: "stop" }),
    ],
    [el("div", { id: "connect-status-table-wrap" }, renderStatusTable(snap, statusCtx))],
  );

  const gatewayCard = buildGatewayGovernanceSection(cfg, endpoints, saveConfig, { binAvail, editable });

  const liveEpByName = new Map(
    (Array.isArray(snap?.endpoints) ? snap.endpoints : []).map((e) => [String(e.name || "").toLowerCase(), e]),
  );

  let epRows;
  if (!loaded) {
    epRows = [emptyBox(t("正在读取 connect.json 配置…"))];
  } else if (configBroken) {
    epRows = [emptyBox(t("connect.json 解析失败，无法安全编辑；请先在终端运行 reach-connect check 排查。"))];
  } else if (endpoints.length === 0) {
    epRows = [emptyBox(t("connect.json 中暂无端点。点击右上角“添加端点”创建 ssh / tls / relay / proxy / gateway 隧道。"))];
  } else {
    epRows = endpoints.map((ep, idx) => {
      const tone = kindTone(ep.kind);
      const kvPairs = summarizeEndpoint(ep);
      const liveEp = liveEpByName.get(String(ep.name || "").toLowerCase()) || null;
      const liveTone = liveEp ? stateTone(liveEp.state) : "";
      const liveBadge = liveEp
        ? pillDot(liveEp.state || "--", liveTone, liveTone === "ok")
        : pill(t("待启动"), "");
      return el(
        "div",
        `row-card endpoint-row tone-${tone}`,
        el(
          "div",
          "row-main",
          el(
            "div",
            "row-title",
            el("span", "row-name mono", ep.name || `endpoint-${idx}`),
            pill((ep.kind || "unknown").toUpperCase(), tone),
            liveBadge,
          ),
          el(
            "div",
            "row-meta endpoint-meta",
            ...(kvPairs.length > 0
              ? kvPairs.map(([k, v]) => el("span", "kv-chip", el("span", "kv-chip-k", k), el("code", "kv-chip-v", v)))
              : [el("code", "small", JSON.stringify(ep))]),
          ),
        ),
        el(
          "div",
          "row-actions",
          button(t("编辑"), "quiet btn-sm", () => openEndpointModal(idx, ep, (i, nextEp) => saveConfig(upsertEndpointInConfig(cfg, i, nextEp))), { disabled: !binAvail || !editable, iconName: "edit" }),
          el("span", { class: "action-sep", "aria-hidden": "true" }),
          button(t("删除"), "danger danger-quiet btn-sm", async () => {
            const ok = await confirmAction({
              title: t("删除端点：{name}", { name: ep.name || `endpoint-${idx}` }),
              message: t("删除后将通过 reach-connect check 重新校验并写回 connect.json，确定删除？"),
              confirmLabel: t("删除端点"),
              danger: true,
            });
            if (ok) saveConfig(removeEndpointFromConfig(cfg, idx));
          }, { disabled: !binAvail || !editable, iconName: "trash" }),
        ),
      );
    });
  }

  const rawJsonText = JSON.stringify(cfg, null, 2);
  const rawLineCount = rawJsonText.split("\n").length;
  const editorCard = sectionCard(
    t("connect.json 端点配置"),
    t("保存前通过 reach-connect check 严格校验（fail-closed）并自动备份 connect.json.bak。"),
    [
      button(t("添加端点"), "primary btn-sm", () => openEndpointModal(-1, null, (i, nextEp) => saveConfig(upsertEndpointInConfig(cfg, i, nextEp))), {
        id: "add-endpoint-btn",
        disabled: !binAvail || !editable,
        iconName: "plus",
      }),
    ],
    [
      el("div", epRows.length > 0 && endpoints.length > 0 ? "row-list" : "stack", ...epRows),
      el(
        "details",
        { id: "connect-raw-details", class: "accordion accordion-subtle" },
        el(
          "summary",
          {},
          el("span", "accordion-summary-main", el("span", {}, t("查看当前 connect.json 原始预览")), el("span", "accordion-meta mono", t("{n} 行", { n: rawLineCount }))),
        ),
        el(
          "div",
          "code-frame",
          el("div", "code-frame-head", el("span", "mono", "connect.json"), button(t("复制 JSON"), "term-btn", () => copyText(rawJsonText, t("已复制 connect.json")), { iconName: "copy" })),
          el("pre", { id: "connect-raw-preview", class: "code-block" }, rawJsonText),
        ),
      ),
    ],
  );

  const curLocale = getLocale();
  const keygenWrap = $("connect-keygen-wrap");
  if (!force && $("connect-status-wrap") && $("connect-gateway-wrap") && $("connect-editor-wrap") && keygenWrap) {
    const prevOpen = Boolean($("connect-raw-details")?.open);
    $("connect-status-wrap").replaceChildren(statusCard);
    if (gatewayCard) $("connect-gateway-wrap").replaceChildren(gatewayCard);
    else $("connect-gateway-wrap").replaceChildren();
    $("connect-editor-wrap").replaceChildren(editorCard);
    if (prevOpen && $("connect-raw-details")) $("connect-raw-details").open = true;
    if (keygenWrap.dataset?.locale !== curLocale) {
      keygenWrap.dataset.locale = curLocale;
      keygenWrap.replaceChildren(buildKeygenSection(actions, binAvail));
    } else {
      const keygenBtn = $("keygen-submit-btn");
      if (keygenBtn) {
        keygenBtn.dataset.binAvail = binAvail ? "1" : "0";
        if (keygenBtn.dataset.busy !== "1") keygenBtn.disabled = !binAvail;
      }
    }
    return;
  }
  const nextKeygenWrap = el("div", { id: "connect-keygen-wrap" }, buildKeygenSection(actions, binAvail));
  nextKeygenWrap.dataset.locale = curLocale;
  root.replaceChildren(
    el("div", { id: "connect-status-wrap" }, statusCard),
    el("div", { id: "connect-gateway-wrap" }, gatewayCard),
    el("div", { id: "connect-editor-wrap" }, editorCard),
    nextKeygenWrap,
  );
}
