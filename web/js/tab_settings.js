// Tab 5: Settings & Metrics — Grouped config.json (Core + collapsible advanced) editor and telemetry panel.
import { $, button, el, pill, sectionCard, showToast } from "./dom.js";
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
    },
  };
  if (hostLabel) cfg.host_label = hostLabel;
  return cfg;
}

function buildSelect(id, options, selected) {
  return el(
    "select",
    { id },
    ...options.map((opt) => {
      const val = typeof opt === "string" ? opt : opt.value;
      const lbl = typeof opt === "string" ? opt : opt.label;
      return el("option", { value: val, selected: String(selected) === String(val) }, lbl);
    }),
  );
}

function buildConfigCard(actions) {
  const data = store.configData;
  const cfg = data?.config || {};
  const adv = cfg.advanced || {};
  const detected = Array.isArray(data?.detected_shells) ? data.detected_shells : store.state?.detected_shells || [];
  const shellOpts = ["auto", ...new Set([...detected, cfg.shell].filter((s) => s && s !== "auto"))];

  const listenEl = el("input", { id: "cfg-listen", value: cfg.listen || "127.0.0.1:42373" });
  const adminEl = el("input", { id: "cfg-admin-listen", value: cfg.admin_listen || "", placeholder: "留空禁用管理端口" });
  const cwdEl = el("input", { id: "cfg-default-cwd", value: cfg.default_cwd || "" });
  const shellEl = buildSelect("cfg-shell", shellOpts, cfg.shell || "auto");
  const modeEl = buildSelect("cfg-mode", ["code", "remote"], cfg.mode || "code");
  const surfaceEl = buildSelect("cfg-tool-surface", ["split", "unified"], cfg.tool_surface || "split");
  const labelEl = el("input", { id: "cfg-host-label", value: cfg.host_label || "", placeholder: "可选主机标签" });
  const hostsEl = el("textarea", { id: "cfg-allowed-hosts", class: "mono", placeholder: "每行一个反代域名或 IP" }, (cfg.allowed_hosts || []).join("\n"));
  const protectedEl = el("textarea", { id: "cfg-protected-paths", class: "mono", placeholder: "每行一个受保护绝对路径" }, (cfg.protected_paths || []).join("\n"));

  const rpmEl = el("input", { id: "cfg-rpm", type: "number", value: String(adv.requests_per_minute ?? 600), min: "10", max: "10000" });
  const maxTokEl = el("input", { id: "cfg-max-tokens", type: "number", value: String(adv.default_max_output_tokens ?? 10000), min: "128", max: "50000" });
  const idleEl = el("input", { id: "cfg-terminal-idle", type: "number", value: String(adv.terminal_idle_s ?? 1800), min: "10" });
  const maxProcEl = el("input", { id: "cfg-max-processes", type: "number", value: String(adv.max_processes ?? 256) });
  const maxMemEl = el("input", { id: "cfg-max-memory", type: "number", value: adv.max_memory_mb != null ? String(adv.max_memory_mb) : "", placeholder: "留空不限制" });
  const durEl = buildSelect("cfg-durability", ["balanced", "strict"], adv.durability || "balanced");
  const sensEl = el("input", { id: "cfg-protect-sensitive", type: "checkbox", checked: adv.protect_sensitive_paths !== false });

  const statusWrap = el("div", { id: "cfg-save-status", class: "pill-list" });
  if (store.restartPending && store.restartChangedFields.length > 0) {
    statusWrap.append(
      pill(`待重启生效：${store.restartChangedFields.join(", ")}`, "warn"),
      button("立即重启生效", "primary btn-sm", () => actions.onRestartCore?.(), { iconName: "power" }),
    );
  }

  const form = el(
    "form",
    {
      id: "config-form",
      onSubmit: async (e) => {
        e.preventDefault();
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
          protect_sensitive_paths: sensEl.checked,
        });
        try {
          const res = await actions.onSaveConfig?.(payload);
          if (res?.restart_required) {
            showToast(`配置已保存（变更：${(res.changed_fields || []).join(", ")}），请重启生效`, "ok");
          } else {
            showToast("配置已保存（无字段变更）", "ok");
          }
        } catch (err) {
          showToast(err.message || "保存配置失败", "err");
        }
      },
    },
    el("div", "config-group-title", "网络监听与默认工作区"),
    el(
      "div",
      "form-grid",
      el("div", "field", el("label", { for: "cfg-listen" }, "MCP 监听地址 (listen)"), listenEl),
      el("div", "field", el("label", { for: "cfg-admin-listen" }, "Admin 监听地址 (admin_listen)"), adminEl),
      el("div", "field full", el("label", { for: "cfg-default-cwd" }, "默认工作目录 (default_cwd)"), cwdEl),
    ),
    el("div", "config-group-title", "运行时与工具面"),
    el(
      "div",
      "form-grid",
      el("div", "field", el("label", { for: "cfg-shell" }, "默认 Shell"), shellEl),
      el("div", "field", el("label", { for: "cfg-mode" }, "默认模式 (mode)"), modeEl),
      el("div", "field", el("label", { for: "cfg-tool-surface" }, "工具暴露面 (tool_surface)"), surfaceEl),
      el("div", "field", el("label", { for: "cfg-host-label" }, "主机标签 (host_label)"), labelEl),
    ),
    el("div", "config-group-title", "接入边界与路径防护"),
    el(
      "div",
      "form-grid",
      el("div", "field", el("label", { for: "cfg-allowed-hosts" }, "允许的反代 Host (allowed_hosts，每行一个)"), hostsEl),
      el("div", "field", el("label", { for: "cfg-protected-paths" }, "受保护目录 (protected_paths，每行一个)"), protectedEl),
    ),
    el(
      "details",
      { id: "cfg-advanced-accordion", class: "accordion" },
      el("summary", {}, "高级设置 (advanced)"),
      el(
        "div",
        "form-grid",
        el("div", "field", el("label", { for: "cfg-rpm" }, "每分钟请求上限 (requests_per_minute)"), rpmEl),
        el("div", "field", el("label", { for: "cfg-max-tokens" }, "默认最大输出 Token (default_max_output_tokens)"), maxTokEl),
        el("div", "field", el("label", { for: "cfg-terminal-idle" }, "终端空闲超时秒数 (terminal_idle_s)"), idleEl),
        el("div", "field", el("label", { for: "cfg-max-processes" }, "最大并发进程数 (max_processes)"), maxProcEl),
        el("div", "field", el("label", { for: "cfg-max-memory" }, "单进程内存上限 MB (max_memory_mb)"), maxMemEl),
        el("div", "field", el("label", { for: "cfg-durability" }, "持久化级别 (durability)"), durEl),
        el("div", "field full", el("label", "checkbox-row", sensEl, el("span", {}, "启用敏感路径保护 (protect_sensitive_paths)"))),
      ),
    ),
    el(
      "div",
      "dialog-foot",
      statusWrap,
      el("button", { id: "cfg-save-btn", type: "submit", class: "primary" }, "保存 config.json"),
    ),
  );
  const markDirty = () => { form.dataset.dirty = "1"; };
  form.addEventListener?.("input", markDirty);
  form.addEventListener?.("change", markDirty);

  return sectionCard(
    "Reach Core 配置 (config.json)",
    `当前配置目录：${data?.home_dir || store.state?.home_dir || "--"}。保存时自动备份 config.json.bak（支持 Ctrl+S 快捷保存）。`,
    [button("重新加载", "quiet btn-sm", () => actions.onReloadConfig?.(), { iconName: "refresh" })],
    [form],
  );
}

export function renderSettingsTab(actions = {}, { fromPoll = false, force = false } = {}) {
  const root = $("panel-settings");
  if (!root) return;
  const metricsCard = buildMetricsSection(store.metrics, {
    onRefresh: actions.onRefreshMetrics,
    onReset: actions.onResetMetrics,
    onChangeChartMetric: (metric) => {
      store.chartMetric = metric;
      if ($("settings-metrics-wrap")) {
        $("settings-metrics-wrap").replaceChildren(
          buildMetricsSection(store.metrics, {
            onRefresh: actions.onRefreshMetrics,
            onReset: actions.onResetMetrics,
            onChangeChartMetric: (next) => {
              store.chartMetric = next;
              renderSettingsTab(actions, { fromPoll: true });
            },
          }),
        );
      }
    },
  });
  // Preserve mounted #config-form drafts, focus, and <details> state across polls and while dirty.
  const existingForm = $("config-form");
  const isDirty = existingForm?.dataset?.dirty === "1";
  if ((fromPoll || (!force && isDirty)) && existingForm && $("settings-metrics-wrap")) {
    $("settings-metrics-wrap").replaceChildren(metricsCard);
    return;
  }
  const configCard = buildConfigCard(actions);
  const metricsWrap = el("div", { id: "settings-metrics-wrap" }, metricsCard);
  root.replaceChildren(configCard, metricsWrap);
}
