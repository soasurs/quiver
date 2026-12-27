import { el, formatClock } from "./format.js";
import { t } from "./i18n.js";

const SVG_NS = "http://www.w3.org/2000/svg";

function svgEl(tag, attrs = null, text = null) {
  const node = document.createElementNS(SVG_NS, tag);
  if (attrs) {
    for (const [k, v] of Object.entries(attrs)) {
      if (v === null || v === undefined || v === false) continue;
      node.setAttribute(k, String(v));
    }
  }
  if (text !== null && text !== undefined) {
    node.textContent = String(text);
  }
  return node;
}

/**
 * Renders an interactive multi-series SVG line chart.
 * series: [{ label, color, dashed, points: [{ ts, val }] }]
 * formatY: (v) => string
 */
export function renderLineChart(container, { series, formatY, emptyText }) {
  const fallbackEmpty = emptyText || t("chart.empty");
  const allPts = [];
  for (const s of series) {
    for (const p of s.points || []) {
      if (Number.isFinite(p.ts) && Number.isFinite(p.val)) {
        allPts.push(p);
      }
    }
  }
  if (allPts.length < 2) {
    container.appendChild(el("div", { class: "chart-empty", text: fallbackEmpty }));
    return;
  }

  let minT = Infinity, maxT = -Infinity, maxV = 0;
  for (const p of allPts) {
    if (p.ts < minT) minT = p.ts;
    if (p.ts > maxT) maxT = p.ts;
    if (p.val > maxV) maxV = p.val;
  }
  if (maxT <= minT) maxT = minT + 1;
  if (maxV <= 0) maxV = 1;
  else maxV *= 1.12;

  const yTicks = [0, 1, 2, 3].map((i) => {
    const v = maxV * (i / 3);
    return { i, v, label: formatY(v) };
  });
  const maxLabelLen = yTicks.reduce((m, tick) => Math.max(m, tick.label.length), 0);

  const W = Math.max(300, Math.round((container.clientWidth || 460) - 20));
  const H = 150;
  const padL = Math.max(58, Math.ceil(maxLabelLen * 6.5) + 12);
  const padR = 12;
  const padT = 14;
  const padB = 22;
  const pw = W - padL - padR;
  const ph = H - padT - padB;

  const xOf = (ts) => padL + ((ts - minT) / (maxT - minT)) * pw;
  const yOf = (val) => padT + ph - (Math.max(0, val) / maxV) * ph;

  const svg = svgEl("svg", {
    viewBox: `0 0 ${W} ${H}`,
    class: "chart-svg",
    preserveAspectRatio: "xMidYMid meet",
  });

  // Grid & Y labels
  for (const tick of yTicks) {
    const y = yOf(tick.v);
    svg.appendChild(svgEl("line", {
      x1: padL, x2: W - padR, y1: y, y2: y,
      stroke: "var(--border)", "stroke-width": 1, "stroke-dasharray": tick.i === 0 ? null : "2 3",
    }));
    svg.appendChild(svgEl("text", {
      x: padL - 7, y: y + 3.5,
      fill: "var(--text-dim)", "font-size": 10, "font-family": "var(--mono)", "text-anchor": "end",
    }, tick.label));
  }

  // X time labels
  const tTicks = [minT, Math.round((minT + maxT) / 2), maxT];
  const anchors = ["start", "middle", "end"];
  tTicks.forEach((ts, idx) => {
    svg.appendChild(svgEl("text", {
      x: xOf(ts), y: H - 5,
      fill: "var(--text-dim)", "font-size": 9, "font-family": "var(--mono)", "text-anchor": anchors[idx],
    }, formatClock(ts).slice(0, 5)));
  });

  // Series paths
  for (const s of series) {
    const pts = (s.points || []).filter((p) => Number.isFinite(p.ts) && Number.isFinite(p.val));
    if (pts.length < 2) continue;
    const d = pts.map((p, i) => `${i === 0 ? "M" : "L"} ${xOf(p.ts).toFixed(1)} ${yOf(p.val).toFixed(1)}`).join(" ");
    if (s.area) {
      const areaD = `${d} L ${xOf(pts[pts.length - 1].ts).toFixed(1)} ${(padT + ph).toFixed(1)} L ${xOf(pts[0].ts).toFixed(1)} ${(padT + ph).toFixed(1)} Z`;
      svg.appendChild(svgEl("path", { d: areaD, fill: s.color, "fill-opacity": 0.12 }));
    }
    svg.appendChild(svgEl("path", {
      d, fill: "none", stroke: s.color, "stroke-width": 1.8,
      "stroke-dasharray": s.dashed ? "4 3" : null,
      "stroke-linejoin": "round", "stroke-linecap": "round",
    }));
  }

  // Hover crosshair
  const crosshair = svgEl("line", {
    x1: 0, x2: 0, y1: padT, y2: padT + ph,
    stroke: "var(--text-dim)", "stroke-width": 1, "stroke-dasharray": "2 2",
    visibility: "hidden",
  });
  svg.appendChild(crosshair);

  const tooltip = el("div", { class: "chart-tooltip hidden" });
  const overlay = svgEl("rect", {
    x: padL, y: padT, width: pw, height: ph, fill: "transparent",
  });
  svg.appendChild(overlay);

  const nearestPoint = (pts, targetTS) => {
    let best = null;
    let bestD = Infinity;
    for (const p of pts) {
      const d = Math.abs(p.ts - targetTS);
      if (d < bestD) { bestD = d; best = p; }
    }
    return best;
  };

  overlay.addEventListener("mousemove", (ev) => {
    let relX;
    const ctm = svg.getScreenCTM();
    if (ctm) {
      const pt = svg.createSVGPoint();
      pt.x = ev.clientX;
      pt.y = ev.clientY;
      relX = pt.matrixTransform(ctm.inverse()).x;
    } else {
      const rect = svg.getBoundingClientRect();
      if (rect.width <= 0) return;
      relX = ((ev.clientX - rect.left) / rect.width) * W;
    }
    const frac = Math.min(1, Math.max(0, (relX - padL) / pw));
    const targetTS = minT + frac * (maxT - minT);

    crosshair.setAttribute("x1", String(xOf(targetTS)));
    crosshair.setAttribute("x2", String(xOf(targetTS)));
    crosshair.setAttribute("visibility", "visible");

    while (tooltip.firstChild) tooltip.removeChild(tooltip.firstChild);
    tooltip.appendChild(el("div", { class: "muted", text: formatClock(Math.round(targetTS)) }));
    for (const s of series) {
      const pt = nearestPoint(s.points || [], targetTS);
      if (!pt) continue;
      const dot = el("span", { text: "● " });
      dot.style.color = s.color;
      tooltip.appendChild(el("div", null, dot, `${s.label}: ${formatY(pt.val)}`));
    }
    tooltip.classList.remove("hidden");

    const boxRect = container.getBoundingClientRect();
    const px = ev.clientX - boxRect.left;
    const left = px > boxRect.width * 0.58 ? px - tooltip.offsetWidth - 12 : px + 12;
    const maxLeft = Math.max(4, boxRect.width - tooltip.offsetWidth - 4);
    tooltip.style.left = `${Math.min(maxLeft, Math.max(4, left))}px`;
    tooltip.style.top = "34px";
  });

  overlay.addEventListener("mouseleave", () => {
    crosshair.setAttribute("visibility", "hidden");
    tooltip.classList.add("hidden");
  });

  container.appendChild(svg);
  container.appendChild(tooltip);

  // Legend
  const legend = el("div", { class: "chart-legend" });
  for (const s of series) {
    if (!s.points || s.points.length === 0) continue;
    const sw = el("span", { class: "chart-swatch" });
    sw.style.background = s.color;
    legend.appendChild(el("span", { class: "chart-legend-item" }, sw, s.label));
  }
  container.appendChild(legend);
}
