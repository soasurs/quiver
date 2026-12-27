import { t } from "./i18n.js";

export function clearEl(node) {
  while (node.firstChild) {
    node.removeChild(node.firstChild);
  }
}

export function el(tag, attrs = null, ...children) {
  const node = document.createElement(tag);
  if (attrs) {
    for (const [k, v] of Object.entries(attrs)) {
      if (v === null || v === undefined || v === false) continue;
      if (k === "class") {
        node.className = v;
      } else if (k === "text") {
        node.textContent = String(v);
      } else if (k.startsWith("on") && typeof v === "function") {
        node.addEventListener(k.slice(2).toLowerCase(), v);
      } else {
        node.setAttribute(k, String(v));
      }
    }
  }
  for (const child of children) {
    if (child === null || child === undefined || child === false) continue;
    if (child instanceof Node) {
      node.appendChild(child);
    } else {
      node.appendChild(document.createTextNode(String(child)));
    }
  }
  return node;
}

export function pill(text, tone = "dim") {
  return el("span", { class: `pill pill-${tone}`, text });
}

export function pairKey(a, b) {
  return a < b ? `${a}-${b}` : `${b}-${a}`;
}

export function formatBps(bps) {
  const n = Number(bps) || 0;
  if (n >= 1e9) return `${(n / 1e9).toFixed(2)} Gbps`;
  if (n >= 1e6) return `${(n / 1e6).toFixed(2)} Mbps`;
  if (n >= 1e3) return `${(n / 1e3).toFixed(1)} Kbps`;
  return `${Math.round(n)} bps`;
}

export function formatMs(ms) {
  if (ms === null || ms === undefined || Number.isNaN(Number(ms))) return "—";
  const n = Number(ms);
  if (n >= 100) return `${n.toFixed(1)} ms`;
  return `${n.toFixed(2)} ms`;
}

export function formatPct(pct) {
  if (pct === null || pct === undefined || Number.isNaN(Number(pct))) return "—";
  return `${Number(pct).toFixed(2)}%`;
}

export function formatUptime(isoStart) {
  if (!isoStart) return "—";
  const ms = Date.now() - Date.parse(isoStart);
  if (Number.isNaN(ms) || ms < 0) return "—";
  const sec = Math.floor(ms / 1000);
  if (sec < 60) return `${sec}s`;
  const min = Math.floor(sec / 60);
  if (min < 60) return `${min}m ${sec % 60}s`;
  const hr = Math.floor(min / 60);
  if (hr < 24) return `${hr}h ${min % 60}m`;
  const d = Math.floor(hr / 24);
  return `${d}d ${hr % 24}h`;
}

export function formatClock(tsOrIso) {
  const d = typeof tsOrIso === "number" ? new Date(tsOrIso * 1000) : new Date(tsOrIso);
  if (Number.isNaN(d.getTime())) return "—";
  return d.toLocaleTimeString([], { hour12: false, hour: "2-digit", minute: "2-digit", second: "2-digit" });
}

export function formatAgo(iso) {
  const ms = Date.now() - Date.parse(iso);
  if (Number.isNaN(ms) || ms < 0) return "";
  const s = Math.floor(ms / 1000);
  if (s < 60) return t("ago.s", { n: s });
  const m = Math.floor(s / 60);
  if (m < 60) return t("ago.m", { n: m });
  const h = Math.floor(m / 60);
  if (h < 24) return t("ago.h", { n: h });
  return t("ago.d", { n: Math.floor(h / 24) });
}

export function nodeName(nodeMap, id) {
  const n = nodeMap.get(id);
  return n ? n.name : `node-${id}`;
}

export function formatHopChain(nodeMap, srcID, path) {
  if (!path || !path.length) return "—";
  const parts = [nodeName(nodeMap, srcID)];
  for (const id of path) {
    parts.push(nodeName(nodeMap, id));
  }
  return parts.join(" → ");
}

export function classifyEvent(reason = "") {
  const r = reason.toLowerCase();
  if (r.includes("failed") || r.includes("unreachable") || r.includes("suspected down")) return "fail";
  if (r.includes("drain")) return "drain";
  if (r.includes("recovered") || r.includes("better path") || r.includes("policy satisfied") || r.includes("family")) return "recover";
  return "info";
}

export function edgeMetricMap(links = []) {
  const map = new Map();
  for (const rep of links) {
    for (const m of rep.links || []) {
      const fam = m.family || "v4";
      map.set(`${rep.node_id}-${m.peer_id}-${fam}`, m);
    }
  }
  return map;
}

export function evalEdgeCost(u, v, family, edgeMap, nodeMap, policy) {
  const uv = edgeMap.get(`${u}-${v}-${family}`);
  const vu = edgeMap.get(`${v}-${u}-${family}`);
  if (!uv && !vu) return null;
  const up = (!uv || uv.up) && (!vu || vu.up);
  const rtt = Math.max(uv?.rtt_p50_ms || 0, vu?.rtt_p50_ms || 0);
  const p95 = Math.max(uv?.rtt_p95_ms || 0, vu?.rtt_p95_ms || 0);
  const jitter = Math.max(uv?.jitter_ms || 0, vu?.jitter_ms || 0);
  const loss = Math.max(uv?.loss_pct || 0, vu?.loss_pct || 0);
  const peakBps = Math.max(uv?.tx_bps || 0, uv?.rx_bps || 0, vu?.tx_bps || 0, vu?.rx_bps || 0);

  let capBps = 0;
  const nu = nodeMap.get(u);
  const nv = nodeMap.get(v);
  if (nu?.max_transit_bps > 0) capBps = nu.max_transit_bps;
  if (nv?.max_transit_bps > 0 && (capBps === 0 || nv.max_transit_bps < capBps)) capBps = nv.max_transit_bps;
  const loadUtil = capBps > 0 && peakBps > 0 ? Math.min(1, peakBps / capBps) : 0;

  const tail = Math.max(0, p95 - rtt);
  const tw = policy?.tail_weight ?? 0.5;
  const jw = policy?.jitter_weight ?? 1.0;
  const lw = policy?.loss_weight ?? 50.0;
  const bw = policy?.load_weight ?? 20.0;

  const tailTerm = tw * tail;
  const jitterTerm = jw * jitter;
  const lossTerm = lw * loss;
  const loadTerm = bw * loadUtil;
  const base = Math.max(0.01, rtt + tailTerm + jitterTerm + lossTerm + loadTerm);
  return {
    family,
    up,
    rtt,
    p95,
    tail,
    jitter,
    loss,
    peakBps,
    capBps,
    loadUtil,
    tailTerm,
    jitterTerm,
    lossTerm,
    loadTerm,
    base,
  };
}

export function buildPathBreakdown(srcID, path, edgeMap, nodeMap, activeFamilies, policy) {
  const hops = [];
  let cur = srcID;
  let total = 0;
  for (let i = 0; i < (path || []).length; i++) {
    const next = path[i];
    const pk = pairKey(cur, next);
    const activeFam = activeFamilies?.[pk];
    let info = null;
    if (activeFam) {
      info = evalEdgeCost(cur, next, activeFam, edgeMap, nodeMap, policy);
    }
    if (!info) {
      const c4 = evalEdgeCost(cur, next, "v4", edgeMap, nodeMap, policy);
      const c6 = evalEdgeCost(cur, next, "v6", edgeMap, nodeMap, policy);
      if (c4 && c6) info = c6.base < c4.base ? c6 : c4;
      else info = c4 || c6;
    }
    const dst = path[path.length - 1];
    const quota = next !== dst ? (nodeMap.get(next)?.quota_penalty || 0) : 0;
    const cost = info ? Math.max(0.01, info.base + quota) : 0;
    total += cost;
    hops.push({ from: cur, to: next, family: info?.family || "v4", info, quota, cost });
    cur = next;
  }
  return { hops, total };
}
