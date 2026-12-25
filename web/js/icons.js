// Pure DOM SVG icon library (zero HTML sinks, zero external assets).

const SVG_NS = "http://www.w3.org/2000/svg";

const ICON_PATHS = {
  sun: [
    ["circle", { cx: "12", cy: "12", r: "4" }],
    ["path", { d: "M12 2v2M12 20v2M4.93 4.93l1.41 1.41M17.66 17.66l1.41 1.41M2 12h2M20 12h2M4.93 19.07l1.41-1.41M17.66 6.34l1.41-1.41" }],
  ],
  moon: [["path", { d: "M21 12.79A9 9 0 1 1 11.21 3 7 7 0 0 0 21 12.79z" }]],
  refresh: [
    ["path", { d: "M21 12a9 9 0 1 1-2.64-6.36" }],
    ["path", { d: "M21 3v6h-6" }],
  ],
  power: [
    ["path", { d: "M12 2v10" }],
    ["path", { d: "M18.4 6.6a9 9 0 1 1-12.77 0" }],
  ],
  play: [["polygon", { points: "6 4 20 12 6 20 6 4" }]],
  stop: [["rect", { x: "5", y: "5", width: "14", height: "14", rx: "2" }]],
  copy: [
    ["rect", { x: "9", y: "9", width: "13", height: "13", rx: "2" }],
    ["path", { d: "M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1" }],
  ],
  plus: [["path", { d: "M12 5v14M5 12h14" }]],
  trash: [
    ["path", { d: "M3 6h18" }],
    ["path", { d: "M8 6V4h8v2" }],
    ["path", { d: "M19 6l-1 14a2 2 0 0 1-2 2H8a2 2 0 0 1-2-2L5 6" }],
  ],
  edit: [
    ["path", { d: "M12 20h9" }],
    ["path", { d: "M16.5 3.5a2.1 2.1 0 0 1 3 3L7 19l-4 1 1-4Z" }],
  ],
  rotate: [
    ["path", { d: "M3 12a9 9 0 1 0 3-6.7L3 8" }],
    ["path", { d: "M3 3v5h5" }],
  ],
  shield: [["path", { d: "M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z" }]],
  download: [
    ["path", { d: "M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4" }],
    ["path", { d: "M7 10l5 5 5-5" }],
    ["path", { d: "M12 15V3" }],
  ],
  search: [
    ["circle", { cx: "11", cy: "11", r: "7" }],
    ["path", { d: "M21 21l-4.35-4.35" }],
  ],
  cpu: [
    ["rect", { x: "6", y: "6", width: "12", height: "12", rx: "2" }],
    ["path", { d: "M9 2v4M15 2v4M9 18v4M15 18v4M2 9h4M2 15h4M18 9h4M18 15h4" }],
  ],
  activity: [["polyline", { points: "22 12 18 12 15 20 9 4 6 12 2 12" }]],
  arrowDown: [
    ["path", { d: "M12 5v14" }],
    ["path", { d: "M19 12l-7 7-7-7" }],
  ],
  arrowUpRight: [
    ["path", { d: "M7 17L17 7" }],
    ["path", { d: "M8 7h9v9" }],
  ],
  key: [
    ["circle", { cx: "8", cy: "15", r: "4" }],
    ["path", { d: "M10.85 12.15L19 4M18 5l2 2M15 8l2 2" }],
  ],
  tunnel: [
    ["circle", { cx: "5", cy: "12", r: "2.5" }],
    ["circle", { cx: "19", cy: "6", r: "2.5" }],
    ["circle", { cx: "19", cy: "18", r: "2.5" }],
    ["path", { d: "M7.3 11l9.4-4M7.3 13l9.4 4" }],
  ],
  terminal: [
    ["rect", { x: "3", y: "4", width: "18", height: "16", rx: "2.5" }],
    ["path", { d: "M7 10l3 2.5L7 15M13 15h4" }],
  ],
  server: [
    ["rect", { x: "3", y: "4", width: "18", height: "7", rx: "2" }],
    ["rect", { x: "3", y: "13", width: "18", height: "7", rx: "2" }],
    ["circle", { cx: "7", cy: "7.5", r: "0.8" }],
    ["circle", { cx: "7", cy: "16.5", r: "0.8" }],
  ],
  radio: [
    ["circle", { cx: "12", cy: "12", r: "2" }],
    ["path", { d: "M16.24 7.76a6 6 0 0 1 0 8.49M7.76 16.24a6 6 0 0 1 0-8.49" }],
  ],
  code: [
    ["polyline", { points: "16 18 22 12 16 6" }],
    ["polyline", { points: "8 6 2 12 8 18" }],
  ],
};

export function svgEl(tag, attrs = {}, ...children) {
  const doc = globalThis.document;
  const node = typeof doc.createElementNS === "function" ? doc.createElementNS(SVG_NS, tag) : doc.createElement(tag);
  if (attrs && typeof attrs === "object") {
    for (const [k, v] of Object.entries(attrs)) {
      if (v === undefined || v === null || v === false) continue;
      node.setAttribute(k, String(v));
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

export function icon(name, className = "ico") {
  const spec = ICON_PATHS[name] || ICON_PATHS.activity;
  const svg = svgEl("svg", {
    class: className,
    viewBox: "0 0 24 24",
    fill: "none",
    stroke: "currentColor",
    "stroke-width": "1.85",
    "stroke-linecap": "round",
    "stroke-linejoin": "round",
    "aria-hidden": "true",
  });
  for (const [tag, attrs] of spec) {
    svg.append(svgEl(tag, attrs));
  }
  return svg;
}
