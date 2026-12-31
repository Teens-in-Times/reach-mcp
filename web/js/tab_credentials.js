// Tab 2: Credentials — Security identity cards, search/filter, policy edit, and IDE-style MCP config modal.
import { $, button, closeDialog, confirmAction, copyText, el, emptyBox, openDialog, pill, pillDot, sectionCard, showToast } from "./dom.js";
import { icon } from "./icons.js";
import { t } from "./i18n.js";
import { MCP_CLIENTS, generateMcpConfig } from "./mcp_templates.js";
import { classifyScopePreset, formatTimestamp, parseLines, scopePresetLabel, store } from "./state.js";

export function buildIssuePayload(formData) {
  const pathMode = formData.path_mode || "all";
  const paths = parseLines(formData.paths || "");
  const payload = {
    label: String(formData.label || "").trim(),
    preset: formData.preset || "full",
    ttl_seconds: Number(formData.ttl_seconds || 7776000),
    path_mode: pathMode,
  };
  const principal = String(formData.principal || "").trim();
  if (principal) payload.principal = principal;
  if (pathMode === "allow") payload.roots = paths;
  if (pathMode === "deny") payload.denied_paths = paths;
  const cwd = String(formData.default_cwd || "").trim();
  if (cwd) payload.default_cwd = cwd;
  if (formData.mode && formData.mode !== "auto") payload.mode = formData.mode;
  if (formData.surface && formData.surface !== "auto") payload.surface = formData.surface;
  const maxTok = String(formData.max_output_tokens ?? "").trim();
  if (maxTok) payload.max_output_tokens = Number(maxTok);
  return payload;
}

let activeTokenDialogRerender = null;

export function rerenderOpenTokenDialog() {
  if ($("token-dialog")?.open && typeof activeTokenDialogRerender === "function") {
    activeTokenDialogRerender();
  }
}

export function openMcpTemplateDialog({ token, mode = "auto", surface = "auto", isFresh = false } = {}) {
  const body = $("token-dialog-body");
  if (!body) return;
  let activeClient = "claude";
  let customUrl = store.state?.local_mcp || "http://127.0.0.1:42373/mcp";
  let hdrMode = mode || "auto";
  let hdrSurface = surface || "auto";

  const renderDialogBody = () => {
    const codePre = el("pre", { id: "mcp-config-output", class: "code-block" });
    const fileHint = el("span", { id: "mcp-config-filename", class: "mono" });
    const updateSnippet = () => {
      const out = generateMcpConfig(activeClient, { url: customUrl, token: token || "<YOUR_TOKEN>", mode: hdrMode, surface: hdrSurface });
      fileHint.textContent = t("目标文件：{filename}", { filename: out.filename });
      codePre.textContent = out.content;
    };

    const segButtons = MCP_CLIENTS.map((c) =>
      el("button", {
        type: "button", class: "seg-btn", "data-mcp-client": c.id, "aria-pressed": String(c.id === activeClient),
        onClick: () => {
          activeClient = c.id;
          for (const b of segButtons) b.setAttribute("aria-pressed", String(b.getAttribute("data-mcp-client") === activeClient));
          updateSnippet();
        },
      }, c.label),
    );

    const urlInput = el("input", {
      id: "mcp-custom-url", type: "url", value: customUrl, placeholder: "https://your-reverse-proxy.example.com/mcp",
      onInput: (e) => { customUrl = e.target.value; updateSnippet(); },
    });
    const makeSelect = (id, opts, current, onChange) =>
      el("select", { id, onChange }, ...opts.map(([v, lbl]) => el("option", { value: v, selected: current === v }, lbl)));

    const modeSelect = makeSelect("mcp-header-mode", [["auto", t("不附带 X-Reach-Mode")], ["code", "code"], ["remote", "remote"]], hdrMode, (e) => { hdrMode = e.target.value; updateSnippet(); });
    const surfaceSelect = makeSelect("mcp-header-surface", [["auto", t("不附带 X-Reach-Surface")], ["split", t("split (4 工具)")], ["unified", t("unified (3 工具)")]], hdrSurface, (e) => { hdrSurface = e.target.value; updateSnippet(); });

    const nodes = [];
    if (isFresh && token) {
      nodes.push(
        el("div", "stack",
          el("span", "meta-label", t("一次性明文 Token（关闭弹窗后无法再次查看）")),
          el("div", "spotlight-box fresh-token",
            el("code", { id: "issued-raw-token", class: "spotlight-code" }, token),
            button(t("复制 Token"), "primary btn-sm", () => copyText(token, t("已复制明文 Token")), { iconName: "copy" }),
          ),
        ),
      );
    }
    nodes.push(
      el("div", "seg-bar", ...segButtons),
      el("div", "form-grid",
        el("div", "field full", el("label", { for: "mcp-custom-url" }, t("MCP 入口地址（可替换为反代或隧道地址）")), urlInput),
        el("div", "field", el("label", { for: "mcp-header-mode" }, t("可选 X-Reach-Mode 请求头")), modeSelect),
        el("div", "field", el("label", { for: "mcp-header-surface" }, t("可选 X-Reach-Surface 请求头")), surfaceSelect),
      ),
      el("div", "code-frame",
        el("div", "code-frame-head",
          fileHint,
          button(t("一键复制配置"), "term-btn", () => copyText(codePre.textContent, t("已复制客户端配置")), { id: "mcp-config-copy-btn", iconName: "copy" }),
        ),
        codePre,
      ),
    );
    body.replaceChildren(...nodes);
    updateSnippet();
  };

  activeTokenDialogRerender = renderDialogBody;
  renderDialogBody();
  openDialog("token-dialog");
}

export function openPolicyDialog(cred) {
  const idEl = $("policy-cred-id");
  const modeEl = $("policy-path-mode");
  if (!idEl || !modeEl) return;
  idEl.value = cred.id;
  const pm = cred.path_mode || "all";
  modeEl.value = pm;
  if ($("policy-paths")) $("policy-paths").value = ((pm === "deny" ? cred.denied_paths : cred.roots) || []).join("\n");
  if ($("policy-paths-wrap")) $("policy-paths-wrap").hidden = pm === "all";
  if ($("policy-default-cwd")) $("policy-default-cwd").value = cred.default_cwd || "";
  if ($("policy-mode")) $("policy-mode").value = cred.mode || "auto";
  if ($("policy-surface")) $("policy-surface").value = cred.surface || "auto";
  if ($("policy-max-output-tokens")) $("policy-max-output-tokens").value = cred.max_output_tokens ?? "";
  openDialog("policy-dialog");
}

function metaTag(label, val) {
  return el("span", "meta-tag", `${label}: `, el("code", {}, val));
}

function renderCredentialCard(cred, actions) {
  const revoked = Boolean(cred.revoked);
  const presetKey = classifyScopePreset(cred.scopes);
  const cardCls = revoked ? "row-card revoked" : presetKey === "full" ? "row-card tone-warn" : "row-card tone-ok";

  const headBadges = [
    revoked ? pill(t("已吊销"), "err") : pillDot(t("有效"), "ok", false),
    pill(t("权限：{label}", { label: scopePresetLabel(cred.scopes) }), presetKey === "full" ? "warn" : presetKey === "write" ? "accent" : ""),
  ];

  const metaTags = [
    metaTag(t("Principal"), cred.principal || "--"),
    metaTag(t("目录"), cred.path_mode || "all"),
    metaTag(t("Mode"), cred.mode || t("跟随服务端")),
    metaTag(t("Surface"), cred.surface || t("跟随服务端")),
    ...(cred.max_output_tokens ? [metaTag(t("输出上限"), `${cred.max_output_tokens} tok`)] : []),
    metaTag(t("到期"), formatTimestamp(cred.expires_at)),
  ];
  if (cred.default_cwd) metaTags.push(metaTag(t("CWD"), cred.default_cwd));
  if (cred.path_mode === "allow" && cred.roots?.length) metaTags.push(metaTag(t("允许"), cred.roots.join(", ")));
  if (cred.path_mode === "deny" && cred.denied_paths?.length) metaTags.push(metaTag(t("禁止"), cred.denied_paths.join(", ")));

  const rowActions = [
    button(t("连接模板"), "quiet btn-sm", () => openMcpTemplateDialog({ token: "<YOUR_TOKEN>", mode: cred.mode || "auto", surface: cred.surface || "auto" }), { iconName: "code" }),
  ];
  if (!revoked) {
    rowActions.push(
      button(t("策略"), "quiet btn-sm", () => openPolicyDialog(cred), { iconName: "edit" }),
      button(t("轮换"), "quiet btn-sm", async () => {
        if (await confirmAction({ title: t("轮换密钥：{name}", { name: cred.label || cred.id }), message: t("轮换将立即生成新 Token 并使旧 Token 失效，确定继续？"), confirmLabel: t("确认轮换"), danger: false })) {
          actions.onRotate?.(cred.id);
        }
      }, { iconName: "rotate" }),
      button(t("吊销"), "danger btn-sm", async () => {
        if (await confirmAction({ title: t("吊销密钥：{name}", { name: cred.label || cred.id }), message: t("吊销后该密钥永久失效且无法恢复，确定立即吊销？"), confirmLabel: t("确认吊销"), danger: true })) {
          actions.onRevoke?.(cred.id);
        }
      }, { iconName: "trash" }),
    );
  }
  return el(
    "div",
    cardCls,
    el("div", "row-main",
      el("div", "row-title", el("span", {}, cred.label || cred.id), el("code", "row-id-code", cred.id), ...headBadges),
      el("div", "row-meta", ...metaTags),
    ),
    el("div", "row-actions", ...rowActions),
  );
}

function renderFilteredList(clients, actions) {
  const q = String(store.credQuery || "").trim().toLowerCase();
  const mode = store.credFilter || "all";
  const filtered = clients.filter((c) => {
    if (mode === "active" && c.revoked) return false;
    if (mode === "revoked" && !c.revoked) return false;
    return !q || [c.label, c.id, c.principal].some((v) => String(v || "").toLowerCase().includes(q));
  });
  if (clients.length === 0) return emptyBox(t("尚未签发客户端密钥。点击右上角“添加客户端”开始配置。"));
  if (filtered.length === 0) return emptyBox(t("没有匹配当前筛选条件的客户端密钥。"));
  return el("div", "stack", ...filtered.map((c) => renderCredentialCard(c, actions)));
}

function filterLabel(mode, clients) {
  if (mode === "active") return t("有效 ({n})", { n: clients.filter((c) => !c.revoked).length });
  if (mode === "revoked") return t("已吊销 ({n})", { n: clients.filter((c) => c.revoked).length });
  return t("全部 ({n})", { n: clients.length });
}

function syncCredFilterCounts(clients) {
  for (const mode of ["all", "active", "revoked"]) {
    const btn = $(`cred-filter-${mode}`);
    if (btn) btn.textContent = filterLabel(mode, clients);
  }
}

export function renderCredentialsTab(actions = {}, { fromPoll = false } = {}) {
  const root = $("panel-credentials");
  if (!root) return;
  if (fromPoll && ($("issue-dialog")?.open || $("policy-dialog")?.open || $("token-dialog")?.open)) return;
  const clients = store.state?.clients || [];
  if (fromPoll && $("cred-list-wrap")) {
    syncCredFilterCounts(clients);
    $("cred-list-wrap").replaceChildren(renderFilteredList(clients, actions));
    return;
  }

  const filterModes = ["all", "active", "revoked"];

  const filterBar = el(
    "div", "filter-bar",
    el("div", "seg-bar", ...filterModes.map((m) =>
      el("button", {
        id: `cred-filter-${m}`, type: "button", class: "seg-btn", "aria-pressed": String((store.credFilter || "all") === m),
        onClick: () => { store.credFilter = m; renderCredentialsTab(actions); },
      }, filterLabel(m, clients)),
    )),
    el("div", "search-wrap", icon("search", "ico"), el("input", {
      id: "cred-search-input", type: "search", class: "search-input", value: store.credQuery || "", placeholder: t("搜索名称 / ID / Principal..."),
      onInput: (e) => { store.credQuery = e.target.value; $("cred-list-wrap")?.replaceChildren(renderFilteredList(store.state?.clients || [], actions)); },
    })),
  );

  root.replaceChildren(
    sectionCard(
      t("客户端密钥"),
      t("为每个 AI 客户端签发独立密钥，支持 3 档权限预设、短时效 TTL 与热更新目录/模式策略。"),
      [button(t("添加客户端"), "primary", () => openDialog("issue-dialog"), { id: "new-client-btn", iconName: "plus" })],
      [filterBar, el("div", { id: "cred-list-wrap" }, renderFilteredList(clients, actions))],
    ),
  );
}

export function bindCredentialDialogs(actions = {}) {
  $("issue-path-mode")?.addEventListener("change", () => {
    if ($("issue-paths-wrap")) $("issue-paths-wrap").hidden = $("issue-path-mode").value === "all";
  });
  $("policy-path-mode")?.addEventListener("change", () => {
    if ($("policy-paths-wrap")) $("policy-paths-wrap").hidden = $("policy-path-mode").value === "all";
  });

  let issueInFlight = false;
  $("issue-form")?.addEventListener("submit", async (e) => {
    e.preventDefault();
    const submitBtn = $("issue-submit") || $("issue-form")?.querySelector?.('button[type="submit"]');
    if (issueInFlight || submitBtn?.disabled) return;
    issueInFlight = true;
    if (submitBtn) submitBtn.disabled = true;
    const payload = buildIssuePayload({
      label: $("issue-label")?.value, principal: $("issue-principal")?.value, preset: $("issue-preset")?.value,
      ttl_seconds: $("issue-ttl")?.value, path_mode: $("issue-path-mode")?.value, paths: $("issue-paths")?.value,
      default_cwd: $("issue-default-cwd")?.value, mode: $("issue-mode")?.value, surface: $("issue-surface")?.value, max_output_tokens: $("issue-max-output-tokens")?.value,
    });
    const epoch = store.authEpoch;
    try {
      const res = await actions.onIssue?.(payload);
      if (epoch !== store.authEpoch) return;
      closeDialog("issue-dialog");
      $("issue-form")?.reset();
      if ($("issue-paths-wrap")) $("issue-paths-wrap").hidden = true;
      if (res?.token) openMcpTemplateDialog({ token: res.token, mode: res.mode || "auto", surface: res.surface || "auto", isFresh: true });
    } catch (err) {
      if (epoch === store.authEpoch) showToast(err.message || t("签发失败"), "err");
    } finally {
      issueInFlight = false;
      if (submitBtn) submitBtn.disabled = false;
    }
  });

  let policyInFlight = false;
  $("policy-form")?.addEventListener("submit", async (e) => {
    e.preventDefault();
    const submitBtn = $("policy-submit") || $("policy-form")?.querySelector?.('button[type="submit"]');
    if (policyInFlight || submitBtn?.disabled) return;
    const epoch = store.authEpoch;
    policyInFlight = true;
    if (submitBtn) submitBtn.disabled = true;
    const id = $("policy-cred-id")?.value;
    const pm = $("policy-path-mode")?.value || "all";
    const paths = parseLines($("policy-paths")?.value || "");
    const payload = {
      path_mode: pm,
      default_cwd: $("policy-default-cwd")?.value?.trim() || null,
      mode: $("policy-mode")?.value === "auto" ? null : $("policy-mode")?.value,
      surface: $("policy-surface")?.value === "auto" ? null : $("policy-surface")?.value,
      max_output_tokens: $("policy-max-output-tokens")?.value?.trim() ? Number($("policy-max-output-tokens").value.trim()) : null,
    };
    if (pm === "allow") payload.roots = paths;
    if (pm === "deny") payload.denied_paths = paths;
    try {
      await actions.onUpdatePolicy?.(id, payload);
      if (epoch !== store.authEpoch) return;
      closeDialog("policy-dialog");
      showToast(t("已更新密钥策略"), "ok");
    } catch (err) {
      if (epoch === store.authEpoch) showToast(err.message || t("更新策略失败"), "err");
    } finally {
      policyInFlight = false;
      if (submitBtn) submitBtn.disabled = false;
    }
  });
}
