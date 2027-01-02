// Tab 5: Settings & Metrics — Grouped config.json (Core + collapsible advanced) editor and telemetry panel.
import { $, button, el, pill, sectionCard, showToast } from "./dom.js";
import { t } from "./i18n.js";
import { buildMetricsSection } from "./metrics.js";
import { parseLines, store } from "./state.js";

function parseNumberOrDefault(raw, fallback) {
  if (raw === "" || raw === null || raw === undefined) return fallback;
  return Number(raw);
}

export function serializeConfigForm(values) {
  const adminListen = String(values.admin_listen || "").trim();
  const hostLabel = String(values.host_label || "").trim();
  const maxMemRaw = String(values.max_memory_mb ?? "").trim();

  const cfg = {
    listen: String(values.listen || "127.0.0.1:42373").trim(),
    admin_listen: adminListen ? adminListen : null,
    default_cwd: String(values.default_cwd || "").trim(),
    shell: values.shell || "auto",
    mode: values.mode || "code",
    tool_surface: values.tool_surface || "split",
    allowed_hosts: parseLines(values.allowed_hosts || ""),
    protected_paths: parseLines(values.protected_paths || ""),
    advanced: {
      requests_per_minute: parseNumberOrDefault(values.requests_per_minute, 600),
      default_max_output_tokens: parseNumberOrDefault(values.default_max_output_tokens, 10000),
      terminal_idle_s: parseNumberOrDefault(values.terminal_idle_s, 1800),
      max_processes: parseNumberOrDefault(values.max_processes, 256),
      max_memory_mb: maxMemRaw ? Number(maxMemRaw) : null,
      durability: values.durability || "balanced",
      protect_sensitive_paths: Boolean(values.protect_sensitive_paths),
      protect_sensitive_reads: Boolean(values.protect_sensitive_reads),
      redact_secrets: Boolean(values.redact_secrets),
      telemetry: values.telemetry === "off" ? "off" : "local",
    },
  };
  if (values.dialect) cfg.advanced.dialect = String(values.dialect);
  if (values.prompt_style) cfg.advanced.prompt_style = String(values.prompt_style);
  if (hostLabel) cfg.host_label = hostLabel;
  return cfg;
}

function buildSelect(id, options, selected) {
  const sel = el(
    "select",
    { id },
    ...options.map((opt) => {
      const val = typeof opt === "string" ? opt : opt.value;
      const lbl = typeof opt === "string" ? opt : opt.label;
      return el("option", { value: val, selected: String(selected) === String(val) }, lbl);
    }),
  );
  sel.value = String(selected);
  return sel;
}

function buildConfigCard(actions) {
  const data = store.configData;
  const cfg = data?.config || {};
  const adv = cfg.advanced || {};
  const detected = Array.isArray(data?.detected_shells) ? data.detected_shells : store.state?.detected_shells || [];
  const shellOpts = ["auto", ...new Set([...detected, cfg.shell].filter((s) => s && s !== "auto"))];

  const listenEl = el("input", { id: "cfg-listen", value: cfg.listen || "127.0.0.1:42373" });
  const adminEl = el("input", { id: "cfg-admin-listen", value: cfg.admin_listen || "", placeholder: t("留空禁用管理端口") });
  const cwdEl = el("input", { id: "cfg-default-cwd", value: cfg.default_cwd || "" });
  const shellEl = buildSelect("cfg-shell", shellOpts, cfg.shell || "auto");
  const modeEl = buildSelect("cfg-mode", ["code", "remote"], cfg.mode || "code");
  const surfaceEl = buildSelect("cfg-tool-surface", ["split", "unified"], cfg.tool_surface || "split");
  const labelEl = el("input", { id: "cfg-host-label", value: cfg.host_label || "", placeholder: t("可选主机标签") });
  const hostsEl = el("textarea", { id: "cfg-allowed-hosts", class: "mono", placeholder: t("每行一个反代域名或 IP") }, (cfg.allowed_hosts || []).join("\n"));
  const protectedEl = el("textarea", { id: "cfg-protected-paths", class: "mono", placeholder: t("每行一个受保护绝对路径") }, (cfg.protected_paths || []).join("\n"));

  const rpmEl = el("input", { id: "cfg-rpm", type: "number", value: String(adv.requests_per_minute ?? 600), min: "10", max: "10000" });
  const maxTokEl = el("input", { id: "cfg-max-tokens", type: "number", value: String(adv.default_max_output_tokens ?? 10000), min: "128", max: "50000" });
  const idleEl = el("input", { id: "cfg-terminal-idle", type: "number", value: String(adv.terminal_idle_s ?? 1800), min: "10" });
  const maxProcEl = el("input", { id: "cfg-max-processes", type: "number", value: String(adv.max_processes ?? 256) });
  const maxMemEl = el("input", { id: "cfg-max-memory", type: "number", value: adv.max_memory_mb != null ? String(adv.max_memory_mb) : "", placeholder: t("留空不限制") });
  const durEl = buildSelect("cfg-durability", ["balanced", "strict"], adv.durability || "balanced");
  const telEl = buildSelect(
    "cfg-telemetry",
    [
      { value: "local", label: t("local（默认本地 SQLite · 零外发）") },
      { value: "off", label: t("off（关闭遥测 · 零建库零落盘）") },
    ],
    adv.telemetry === "off" ? "off" : "local",
  );
  const sensEl = el("input", { id: "cfg-protect-sensitive", type: "checkbox", checked: adv.protect_sensitive_paths !== false });
  const sensReadEl = el("input", { id: "cfg-protect-sensitive-reads", type: "checkbox", checked: Boolean(adv.protect_sensitive_reads) });
  const redactEl = el("input", { id: "cfg-redact-secrets", type: "checkbox", checked: Boolean(adv.redact_secrets) });

  const statusWrap = el("div", { id: "cfg-save-status", class: "pill-list" });
  if (store.restartPending && store.restartChangedFields.length > 0) {
    statusWrap.append(
      pill(t("待重启生效：{fields}", { fields: store.restartChangedFields.join(", ") }), "warn"),
      button(t("立即重启生效"), "primary btn-sm", () => actions.onRestartCore?.(), { iconName: "power" }),
    );
  }

  let saveInFlight = false;
  const saveBtn = el("button", { id: "cfg-save-btn", type: "submit", class: "primary" }, t("保存 config.json"));
  const form = el(
    "form",
    {
      id: "config-form",
      onSubmit: async (e) => {
        e.preventDefault();
        if (saveInFlight || saveBtn.disabled) return;
        const epoch = store.authEpoch;
        saveInFlight = true;
        saveBtn.disabled = true;
        const payload = serializeConfigForm({
          listen: listenEl.value,
          admin_listen: adminEl.value,
          default_cwd: cwdEl.value,
          shell: shellEl.value,
          mode: modeEl.value,
          tool_surface: surfaceEl.value,
          host_label: labelEl.value,
          allowed_hosts: hostsEl.value,
          protected_paths: protectedEl.value,
          requests_per_minute: rpmEl.value,
          default_max_output_tokens: maxTokEl.value,
          terminal_idle_s: idleEl.value,
          max_processes: maxProcEl.value,
          max_memory_mb: maxMemEl.value,
          durability: durEl.value,
          telemetry: telEl.value,
          dialect: adv.dialect,
          prompt_style: adv.prompt_style,
          protect_sensitive_paths: sensEl.checked,
          protect_sensitive_reads: sensReadEl.checked,
          redact_secrets: redactEl.checked,
        });
        try {
          const res = await actions.onSaveConfig?.(payload);
          if (epoch !== store.authEpoch || !res) return;
          if (res.restart_required) {
            showToast(t("配置已保存（变更：{fields}），请重启生效", { fields: (res.changed_fields || []).join(", ") }), "ok");
          } else {
            showToast(t("配置已保存（无字段变更）"), "ok");
          }
        } catch (err) {
          if (epoch === store.authEpoch) showToast(err.message || t("保存配置失败"), "err");
        } finally {
          saveInFlight = false;
          saveBtn.disabled = false;
        }
      },
    },
    el("div", "config-group-title", t("网络监听与默认工作区")),
    el(
      "div",
      "form-grid",
      el("div", "field", el("label", { for: "cfg-listen" }, t("MCP 监听地址 (listen)")), listenEl),
      el("div", "field", el("label", { for: "cfg-admin-listen" }, t("Admin 监听地址 (admin_listen)")), adminEl),
      el("div", "field full", el("label", { for: "cfg-default-cwd" }, t("默认工作目录 (default_cwd)")), cwdEl),
    ),
    el("div", "config-group-title", t("运行时与工具面")),
    el(
      "div",
      "form-grid",
      el("div", "field", el("label", { for: "cfg-shell" }, t("默认 Shell")), shellEl),
      el("div", "field", el("label", { for: "cfg-mode" }, t("默认模式 (mode)")), modeEl),
      el("div", "field", el("label", { for: "cfg-tool-surface" }, t("工具暴露面 (tool_surface)")), surfaceEl),
      el("div", "field", el("label", { for: "cfg-host-label" }, t("主机标签 (host_label)")), labelEl),
    ),
    el("div", "config-group-title", t("接入边界与路径防护")),
    el(
      "div",
      "form-grid",
      el("div", "field", el("label", { for: "cfg-allowed-hosts" }, t("允许的反代 Host (allowed_hosts，每行一个)")), hostsEl),
      el("div", "field", el("label", { for: "cfg-protected-paths" }, t("受保护目录 (protected_paths，每行一个)")), protectedEl),
    ),
    el(
      "details",
      { id: "cfg-advanced-accordion", class: "accordion" },
      el("summary", {}, t("高级设置 (advanced)")),
      el(
        "div",
        "form-grid",
        el("div", "field", el("label", { for: "cfg-rpm" }, t("每分钟请求上限 (requests_per_minute)")), rpmEl),
        el("div", "field", el("label", { for: "cfg-max-tokens" }, t("默认最大输出 Token (default_max_output_tokens)")), maxTokEl),
        el("div", "field", el("label", { for: "cfg-terminal-idle" }, t("终端空闲超时秒数 (terminal_idle_s)")), idleEl),
        el("div", "field", el("label", { for: "cfg-max-processes" }, t("最大并发进程数 (max_processes)")), maxProcEl),
        el("div", "field", el("label", { for: "cfg-max-memory" }, t("单进程内存上限 MB (max_memory_mb)")), maxMemEl),
        el("div", "field", el("label", { for: "cfg-durability" }, t("持久化级别 (durability)")), durEl),
        el(
          "div",
          "field",
          el("label", { for: "cfg-telemetry" }, t("本地遥测模式 (telemetry)")),
          telEl,
          store.telemetryV2?.query?.env_forced_off
            ? pill(t("当前已被环境变量 REACH_TELEMETRY=off 强制关闭（零落盘）"), "warn")
            : null,
        ),
        el("div", "field full", el("label", "checkbox-row", sensEl, el("span", {}, t("启用敏感路径保护 (protect_sensitive_paths)")))),
        el("div", "field full", el("label", "checkbox-row", sensReadEl, el("span", {}, t("启用敏感凭证读取拦截 (protect_sensitive_reads)")))),
        el("div", "field full", el("label", "checkbox-row", redactEl, el("span", {}, t("启用输出流凭据自动脱敏 (redact_secrets)")))),
      ),
    ),
    el(
      "div",
      "dialog-foot",
      statusWrap,
      saveBtn,
    ),
  );
  const markDirty = () => { form.dataset.dirty = "1"; };
  form.addEventListener?.("input", markDirty);
  form.addEventListener?.("change", markDirty);

  return sectionCard(
    t("Reach Core 配置 (config.json)"),
    t("当前配置目录：{dir}。保存时自动备份 config.json.bak（支持 Ctrl+S 快捷保存）。", { dir: data?.home_dir || store.state?.home_dir || "--" }),
    [button(t("重新加载"), "quiet btn-sm", () => actions.onReloadConfig?.(), { iconName: "refresh" })],
    [form],
  );
}

function upgradePhaseTone(phase) {
  if (phase === "succeeded") return "ok";
  if (phase === "failed") return "err";
  if (phase === "rolled_back" || phase === "preparing" || phase === "swapping" || phase === "verifying") return "warn";
  return "";
}

function buildUpgradeStatusSummary(actions) {
  const st = store.state || {};
  const up = st.upgrade_status || null;
  const slot = st.rollback_slot || null;
  const busy = Boolean(store.upgrading || st.upgrade_active);
  const pills = el(
    "div",
    "pill-list",
    pill(t("当前版本 v{v}", { v: st.version || "--" }), "ok"),
  );
  if (busy) pills.append(pill(t("升级/回滚执行中"), "warn"));
  if (up?.phase) {
    const opLbl = up.operation === "rollback" ? t("回滚") : t("升级");
    const target = up.to_version ? ` -> ${up.to_version}` : "";
    const mode = up.core_only ? " [core-only]" : "";
    pills.append(pill(t("最近{op}：{phase}{target}{mode}", { op: opLbl, phase: up.phase, target, mode }), upgradePhaseTone(up.phase)));
  }
  if (st.rollback_available && slot) {
    const rbBtn = button(
      t("回滚至 v{v}", { v: slot.from_version }),
      "quiet btn-sm",
      async () => {
        if (rbBtn.disabled || store.restarting || store.upgrading) return;
        rbBtn.disabled = true;
        try {
          await actions.onRollbackCore?.({ core_only: Boolean($("upgrade-core-only")?.checked ?? true) });
        } finally {
          rbBtn.disabled = Boolean(store.upgrading || store.state?.upgrade_active);
        }
      },
      { id: "upgrade-rollback-btn", disabled: busy },
    );
    pills.append(
      pill(t("可回滚至 v{v}{coreOnly}", { v: slot.from_version, coreOnly: slot.core_only ? " (core-only)" : "" }), "warn"),
      rbBtn,
    );
  }
  const nodes = [pills];
  if (up?.error) {
    nodes.push(el("p", "muted mono", t("最近错误：{err}", { err: up.error })));
  }
  return el("div", { id: "settings-upgrade-status-wrap" }, ...nodes);
}

function buildUpgradeCard(actions) {
  const st = store.state || {};
  const busy = Boolean(store.upgrading || st.upgrade_active);
  const verEl = el("input", {
    id: "upgrade-version-input",
    placeholder: t("留空自动获取最新 Release，如 v0.4.7"),
  });
  const coreOnlyEl = el("input", {
    id: "upgrade-core-only",
    type: "checkbox",
    checked: true,
  });
  const submitBtn = el("button", { id: "upgrade-submit-btn", type: "submit", class: "primary", disabled: busy }, t("执行版本升级"));
  const form = el(
    "form",
    {
      id: "upgrade-form",
      onSubmit: async (e) => {
        e.preventDefault();
        if (submitBtn.disabled || store.restarting || store.upgrading) return;
        submitBtn.disabled = true;
        const version = String(verEl.value || "").trim();
        const payload = { core_only: Boolean(coreOnlyEl.checked) };
        if (version) payload.version = version;
        try {
          await actions.onUpgradeCore?.(payload);
        } finally {
          submitBtn.disabled = Boolean(store.upgrading || store.state?.upgrade_active);
        }
      },
    },
    buildUpgradeStatusSummary(actions),
    el(
      "div",
      "form-grid",
      el("div", "field full", el("label", { for: "upgrade-version-input" }, t("目标版本标签（可选）")), verEl),
      el(
        "div",
        "field full",
        el("label", "checkbox-row", coreOnlyEl, el("span", {}, t("仅升级 Reach Core（保持 reach-connect 隧道不断线）"))),
      ),
    ),
    el(
      "div",
      "dialog-foot",
      el("span", "muted", t("两阶段安全升级：先在线下载校验并预检新版二进制，再由独立进程原子切换并自动验证 /health。")),
      submitBtn,
    ),
  );
  return sectionCard(
    t("版本升级与回滚 (Self-Upgrade)"),
    t("支持 Core-Only 不停隧道升级、SHA-256 强制校验与单槽自动回滚。"),
    [],
    [form],
  );
}

export function renderSettingsTab(actions = {}, { fromPoll = false, force = false } = {}) {
  const root = $("panel-settings");
  if (!root) return;
  const prevAdvOpen = Boolean($("cfg-advanced-accordion")?.open);
  const prevRuntimeOpen = Boolean($("obs-runtime-details")?.open);
  const replaceObservatory = (card, restoreOpen) => {
    const wrap = $("settings-metrics-wrap");
    if (!wrap) return;
    wrap.replaceChildren(card);
    if (restoreOpen && $("obs-runtime-details")) {
      $("obs-runtime-details").open = true;
    }
  };
  const buildObservatory = () =>
    buildMetricsSection(store.metrics, {
      v2: store.telemetryV2,
      onRefresh: actions.onRefreshMetrics,
      onReset: actions.onResetMetrics,
      onExport: actions.onExportMetrics,
      onQueryChange: (patch, refetch = true) => {
        if (patch && ("window" in patch || "agent" in patch || "verA" in patch || "verB" in patch)) {
          store.telemetryV2.compare = null;
        }
        Object.assign(store.telemetryV2, patch || {});
        if (refetch && actions.onRefreshMetrics) {
          actions.onRefreshMetrics({ fromFilter: true });
        } else {
          const liveOpen = Boolean($("obs-runtime-details")?.open);
          replaceObservatory(buildObservatory(), liveOpen);
        }
      },
      onChangeChartMetric: (metric) => {
        store.chartMetric = metric;
        const liveOpen = Boolean($("obs-runtime-details")?.open);
        replaceObservatory(buildObservatory(), liveOpen);
      },
    });
  const metricsCard = buildObservatory();
  // Preserve mounted #config-form & #upgrade-form drafts, active <select> focus, and <details> state across polls.
  const existingForm = $("config-form");
  const isDirty = existingForm?.dataset?.dirty === "1";
  const activeEl = globalThis.document?.activeElement;
  const obsSelectFocused =
    fromPoll &&
    String(activeEl?.tagName || "").toUpperCase() === "SELECT" &&
    String(activeEl?.id || "").startsWith("obs-");
  if ((fromPoll || (!force && isDirty)) && existingForm && $("settings-metrics-wrap")) {
    if (!obsSelectFocused) {
      replaceObservatory(metricsCard, prevRuntimeOpen);
    }
    const upStatusWrap = $("settings-upgrade-status-wrap");
    if (upStatusWrap) {
      const fresh = buildUpgradeStatusSummary(actions);
      upStatusWrap.replaceChildren(...fresh.children);
    }
    const submitBtn = $("upgrade-submit-btn");
    if (submitBtn) submitBtn.disabled = Boolean(store.upgrading || store.state?.upgrade_active);
    return;
  }
  const upgradeCard = buildUpgradeCard(actions);
  const configCard = buildConfigCard(actions);
  const metricsWrap = el("div", { id: "settings-metrics-wrap" }, metricsCard);
  root.replaceChildren(upgradeCard, configCard, metricsWrap);
  if (prevAdvOpen && $("cfg-advanced-accordion")) $("cfg-advanced-accordion").open = true;
  if (prevRuntimeOpen && $("obs-runtime-details")) $("obs-runtime-details").open = true;
}
