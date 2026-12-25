// Safe DOM construction helpers (strictly zero HTML sinks).

export function $(id, doc = globalThis.document) {
  return doc ? doc.getElementById(id) : null;
}

export function el(tag, attrs = {}, ...children) {
  const doc = globalThis.document;
  const node = doc.createElement(tag);
  if (typeof attrs === "string") {
    if (attrs) node.className = attrs;
  } else if (attrs && typeof attrs === "object") {
    for (const [k, v] of Object.entries(attrs)) {
      if (v === undefined || v === null || v === false) continue;
      if (k === "class" || k === "className") {
        node.className = String(v);
      } else if (k === "text") {
        node.textContent = String(v);
      } else if (k === "value") {
        node.value = String(v);
      } else if (k === "checked") {
        node.checked = Boolean(v);
      } else if (k === "disabled") {
        node.disabled = Boolean(v);
      } else if (k === "hidden") {
        node.hidden = Boolean(v);
      } else if (k.startsWith("on") && typeof v === "function") {
        node.addEventListener(k.slice(2).toLowerCase(), v);
      } else {
        node.setAttribute(k, v === true ? "" : String(v));
      }
    }
  }
  for (const child of children) {
    if (child === null || child === undefined || child === false) continue;
    if (typeof child === "string" || typeof child === "number") {
      node.append(doc.createTextNode(String(child)));
    } else {
      node.append(child);
    }
  }
  return node;
}

export function pill(text, tone = "") {
  return el("span", tone ? `pill ${tone}` : "pill", text);
}

export function button(label, className, onClick, extra = {}) {
  return el("button", { type: "button", class: className, onClick, ...extra }, label);
}

export function emptyBox(message) {
  return el("div", "empty", message);
}

export function statCard(label, value, sub = "") {
  return el(
    "div",
    "stat-card",
    el("span", "meta-label", label),
    el("div", "stat-value", String(value)),
    sub ? el("div", "stat-sub", sub) : null,
  );
}

export function sectionCard(title, subtitle, actions = [], bodyNodes = []) {
  const head = el(
    "div",
    "section-heading",
    el("div", {}, el("h2", {}, title), subtitle ? el("p", "muted small", subtitle) : null),
    actions.length > 0 ? el("div", "section-actions", ...actions) : null,
  );
  return el("div", "section", head, ...bodyNodes);
}

export function openDialog(id) {
  const dlg = $(id);
  if (!dlg) return;
  if (typeof dlg.showModal === "function") {
    if (!dlg.open) dlg.showModal();
  } else {
    dlg.open = true;
    dlg.hidden = false;
  }
}

export function closeDialog(id) {
  const dlg = $(id);
  if (!dlg) return;
  if (typeof dlg.close === "function" && dlg.open) {
    dlg.close();
  } else {
    dlg.open = false;
  }
}

let toastTimer = null;

export function showToast(message) {
  const box = $("toast");
  if (!box) return;
  box.textContent = String(message || "");
  box.hidden = false;
  if (toastTimer) clearTimeout(toastTimer);
  toastTimer = setTimeout(() => {
    box.hidden = true;
  }, 3200);
}

export async function copyText(text, successMsg = "已复制到剪贴板") {
  const str = String(text || "");
  if (globalThis.navigator?.clipboard?.writeText) {
    try {
      await globalThis.navigator.clipboard.writeText(str);
      showToast(successMsg);
      return true;
    } catch {
      // Fall through to execCommand fallback if unavailable.
    }
  }
  showToast("复制失败，请手动选择复制");
  return false;
}
