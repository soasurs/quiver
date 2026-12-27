import { pairKey, evalEdgeCost, formatBps, formatMs } from "./format.js";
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

function edgeSetFromPath(src, path) {
  const out = new Set();
  if (!path || !path.length) return out;
  let cur = src;
  for (const next of path) {
    out.add(pairKey(cur, next));
    cur = next;
  }
  return out;
}

function computeLayout(nodes) {
  const cols = { domestic: [], relay: [], oversea: [] };
  for (const n of nodes) {
    const bucket = cols[n.role] || cols.oversea;
    bucket.push(n);
  }
  cols.domestic.sort((a, b) => a.node_id - b.node_id);
  cols.relay.sort((a, b) => (Number(Boolean(a.standby)) - Number(Boolean(b.standby))) || (a.node_id - b.node_id));
  cols.oversea.sort((a, b) => a.node_id - b.node_id);

  const nonEmptyCols = ["domestic", "relay", "oversea"].filter((k) => cols[k].length > 0);
  const colX = {};
  if (nonEmptyCols.length === 1) {
    colX[nonEmptyCols[0]] = 430;
  } else if (nonEmptyCols.length === 2) {
    colX[nonEmptyCols[0]] = 230;
    colX[nonEmptyCols[1]] = 630;
  } else {
    colX.domestic = 135;
    colX.relay = 405;
    colX.oversea = 665;
  }

  const pos = new Map();
  const topY = 76;
  const botY = 382;
  for (const role of nonEmptyCols) {
    const list = cols[role];
    const x = colX[role];
    for (let i = 0; i < list.length; i++) {
      let y;
      if (list.length === 1) {
        y = (topY + botY) / 2;
      } else {
        y = topY + (i * (botY - topY)) / (list.length - 1);
      }
      pos.set(list[i].node_id, { x, y, col: role, idx: i, colLen: list.length });
    }
  }
  return { pos, colX, nonEmptyCols };
}

function summarizePair(a, b, edgeMap, nodeMap, activeFamilies, policy) {
  const pk = pairKey(a, b);
  const activeFam = activeFamilies?.[pk] || "";
  const c4 = evalEdgeCost(a, b, "v4", edgeMap, nodeMap, policy);
  const c6 = evalEdgeCost(a, b, "v6", edgeMap, nodeMap, policy);
  if (!c4 && !c6) return null;

  const dual = Boolean(c4 && c6);
  const primary = (activeFam === "v6" ? c6 : c4) || c4 || c6;
  const anyUp = Boolean(c4?.up || c6?.up);
  const peakBps = Math.max(c4?.peakBps || 0, c6?.peakBps || 0);
  const maxLoss = primary.loss;
  const maxLoad = primary.loadUtil;
  const degraded = anyUp && (maxLoss > 1 || maxLoad > 0.75 || (primary.tail > 15 && primary.rtt > 0 && primary.tail / primary.rtt > 0.4));

  return {
    pk,
    a,
    b,
    dual,
    activeFam: activeFam || primary.family,
    up: anyUp,
    rtt: primary.rtt,
    peakBps,
    degraded,
    c4,
    c6,
  };
}

function buildCurve(pa, pb) {
  const dx = pb.x - pa.x;
  const dy = pb.y - pa.y;
  if (Math.abs(dx) < 5) {
    // Same column: curve outward so non-adjacent nodes don't pass through middle nodes.
    const dist = Math.abs(dy);
    const dir = pa.col === "domestic" ? -1 : 1;
    const bow = dist > 165 ? (dir > 0 ? 236 : -190) : 34 * dir;
    const cx = pa.x + bow;
    const cy = (pa.y + pb.y) / 2;
    return {
      d: `M ${pa.x} ${pa.y} Q ${cx} ${cy} ${pb.x} ${pb.y}`,
      lx: 0.25 * pa.x + 0.5 * cx + 0.25 * pb.x,
      ly: 0.25 * pa.y + 0.5 * cy + 0.25 * pb.y,
    };
  }
  const cx = (pa.x + pb.x) / 2;
  const cy = (pa.y + pb.y) / 2;
  return {
    d: `M ${pa.x} ${pa.y} L ${pb.x} ${pb.y}`,
    lx: cx,
    ly: cy,
  };
}

export function renderTopology(svg, state, callbacks) {
  while (svg.firstChild) svg.removeChild(svg.firstChild);

  const topo = state.topology;
  if (!topo || !topo.nodes || !topo.nodes.length) {
    svg.appendChild(svgEl("text", {
      x: 430, y: 220, fill: "#64748b", "text-anchor": "middle", "font-size": 13,
    }, t("topo.noData")));
    return;
  }

  const nodes = topo.nodes;
  const nodeMap = state.nodeMap;
  const edgeMap = state.edgeMap;
  const onlineSet = state.onlineSet;
  const suspectSet = state.suspectSet;
  const autoDrainSet = state.autoDrainSet;
  const ackMap = topo.ack_epochs || {};
  const pushedMap = topo.pushed_epochs || {};
  const activeFamilies = topo.active_families || {};
  const policy = topo.policy || {};

  const { pos, colX, nonEmptyCols } = computeLayout(nodes);

  // Subtle column headers
  const labelsLayer = svgEl("g");
  for (const role of nonEmptyCols) {
    labelsLayer.appendChild(svgEl("text", {
      x: colX[role], y: 24, class: "topo-col-label",
    }, t(`role.${role}`)));
  }
  svg.appendChild(labelsLayer);

  // Determine highlighted path edges if a path is selected
  let highlightPrimary = new Set();
  let highlightBackup = new Set();
  let hopOrder = new Map();
  if (state.selection?.type === "path") {
    const p = (topo.paths || []).find((x) => pairKey(x.src_node, x.dst_node) === state.selection.key);
    if (p) {
      highlightPrimary = edgeSetFromPath(p.src_node, p.primary);
      highlightBackup = edgeSetFromPath(p.src_node, p.backup);
      hopOrder.set(p.src_node, 0);
      (p.primary || []).forEach((id, i) => hopOrder.set(id, i + 1));
    }
  }
  const hasPathHighlight = highlightPrimary.size > 0 || highlightBackup.size > 0;

  // Gather unique node pairs that have link telemetry
  const seenPairs = new Set();
  const pairs = [];
  for (const rep of topo.links || []) {
    for (const m of rep.links || []) {
      const pk = pairKey(rep.node_id, m.peer_id);
      if (seenPairs.has(pk)) continue;
      seenPairs.add(pk);
      const a = Math.min(rep.node_id, m.peer_id);
      const b = Math.max(rep.node_id, m.peer_id);
      const sum = summarizePair(a, b, edgeMap, nodeMap, activeFamilies, policy);
      if (sum) pairs.push(sum);
    }
  }

  // Draw normal edges first, highlighted edges on top
  pairs.sort((x, y) => {
    const xPri = highlightPrimary.has(x.pk) ? 2 : highlightBackup.has(x.pk) ? 1 : 0;
    const yPri = highlightPrimary.has(y.pk) ? 2 : highlightBackup.has(y.pk) ? 1 : 0;
    return xPri - yPri;
  });

  const edgesLayer = svgEl("g");
  for (const sum of pairs) {
    const pa = pos.get(sum.a);
    const pb = pos.get(sum.b);
    if (!pa || !pb) continue;

    const isPrimary = highlightPrimary.has(sum.pk);
    const isBackup = highlightBackup.has(sum.pk) && !isPrimary;
    const isSelected = state.selection?.type === "link" && state.selection.key === sum.pk;
    const isNodeAdj = state.selection?.type === "node" && (sum.a === state.selection.id || sum.b === state.selection.id);
    const dimmed =
      (hasPathHighlight && !isPrimary && !isBackup) ||
      (state.selection?.type === "node" && !isNodeAdj);

    const g = svgEl("g", {
      class: `topo-edge${dimmed ? " dimmed" : ""}${isSelected ? " selected" : ""}`,
    });

    const na = nodeMap.get(sum.a);
    const nb = nodeMap.get(sum.b);
    const standbyEdge = Boolean(na?.standby || nb?.standby);

    let stroke = "var(--ok)";
    let dash = null;
    if (!sum.up) {
      stroke = "var(--bad)";
      dash = "4 4";
    } else if (standbyEdge && !isPrimary && !isBackup) {
      stroke = "var(--text-dim)";
      dash = "3 4";
    } else if (sum.degraded) {
      stroke = "var(--warn)";
    }
    if (isSelected && !isPrimary) {
      stroke = "var(--accent)";
    }

    const baseWidth = Math.min(5, Math.max(1.8, 1.8 + Math.log10(Math.max(1, sum.peakBps / 1e4)) * 0.7));
    const width = isPrimary ? 3.8 : isBackup ? 2.8 : isSelected ? 3.4 : baseWidth;

    const curve = buildCurve(pa, pb);
    g.appendChild(svgEl("path", { d: curve.d, class: "topo-edge-hit" }));

    const lineClass = `topo-edge-line${isPrimary ? " topo-edge-primary" : isBackup ? " topo-edge-backup" : ""}`;
    g.appendChild(svgEl("path", {
      d: curve.d,
      class: lineClass,
      stroke,
      "stroke-width": width,
      "stroke-dasharray": (!isPrimary && !isBackup && dash) ? dash : null,
    }));

    const famTag = sum.dual ? `${sum.activeFam}*` : sum.activeFam;
    const labelText = sum.up ? `${formatMs(sum.rtt).replace(" ms", "ms")} ${famTag}` : "DOWN";
    const lw = Math.max(54, labelText.length * 6.0 + 10);
    if (!dimmed || isSelected || isPrimary || isBackup) {
      g.appendChild(svgEl("rect", {
        x: curve.lx - lw / 2,
        y: curve.ly - 9,
        width: lw,
        height: 18,
        class: "topo-edge-label-bg",
      }));
      g.appendChild(svgEl("text", {
        x: curve.lx,
        y: curve.ly,
        class: "topo-edge-label",
      }, labelText));
    }

    const tip = `${na?.name || sum.a} ↔ ${nb?.name || sum.b} (${famTag}) | ${sum.up ? formatMs(sum.rtt) : "DOWN"} | peak ${formatBps(sum.peakBps)}`;
    g.appendChild(svgEl("title", null, tip));
    g.addEventListener("click", (ev) => {
      ev.stopPropagation();
      callbacks.onSelectLink(sum.pk);
    });
    edgesLayer.appendChild(g);
  }
  svg.appendChild(edgesLayer);

  // Draw nodes
  const nodesLayer = svgEl("g");
  const W = 132;
  const H = 56;
  for (const n of nodes) {
    const p = pos.get(n.node_id);
    if (!p) continue;
    const online = onlineSet.has(n.node_id);
    const suspect = suspectSet.has(n.node_id);
    const autoDrained = autoDrainSet.has(n.node_id);
    const isSelected = state.selection?.type === "node" && state.selection.id === n.node_id;
    const isOnPath = hopOrder.has(n.node_id);
    const ackEp = ackMap[String(n.node_id)] || ackMap[n.node_id] || 0;
    const pushedEp = pushedMap[String(n.node_id)] || pushedMap[n.node_id] || 0;
    const isLagging =
      online &&
      Array.isArray(n.prefixes) &&
      n.prefixes.length > 0 &&
      pushedEp > 0 &&
      ackEp < pushedEp;

    const dimmed = hasPathHighlight && !isOnPath && !state.backupNodeSet.has(n.node_id);
    const cls = [
      "topo-node",
      isSelected ? "selected" : "",
      !online ? "offline" : "",
      n.drain ? "drained" : "",
      suspect ? "suspect" : "",
      dimmed ? "dimmed" : "",
    ].filter(Boolean).join(" ");

    const g = svgEl("g", { class: cls });
    g.appendChild(svgEl("rect", {
      x: p.x - W / 2,
      y: p.y - H / 2,
      width: W,
      height: H,
      class: "topo-node-rect",
    }));

    // Status indicator dot
    const dotColor = suspect || !online ? "var(--bad)" : n.drain ? "var(--warn)" : isLagging ? "var(--warn)" : "var(--ok)";
    g.appendChild(svgEl("circle", {
      cx: p.x - W / 2 + 13,
      cy: p.y - 8,
      r: 4.5,
      fill: dotColor,
    }));

    g.appendChild(svgEl("text", {
      x: p.x - W / 2 + 23,
      y: p.y - 4,
      class: "topo-node-name",
    }, n.name));

    const meta = n.node_id + (n.endpoint_v6 ? " · v4/v6" : " · v4");
    g.appendChild(svgEl("text", {
      x: p.x - W / 2 + 12,
      y: p.y + 13,
      class: "topo-node-sub",
    }, `#${meta}`));

    // Compact corner tag
    let tag = null;
    let tagBg = null;
    let tagFg = null;
    if (suspect) {
      tag = t("badge.suspect"); tagBg = "var(--bad)"; tagFg = "#fff";
    } else if (n.drain) {
      tag = autoDrained ? t("badge.autoDrain") : t("badge.drain"); tagBg = "var(--warn)"; tagFg = "#090d14";
    } else if (!online) {
      tag = t("badge.offline"); tagBg = "var(--bad)"; tagFg = "#fff";
    } else if (n.standby) {
      tag = t("badge.standby"); tagBg = "var(--surface-2)"; tagFg = "var(--text-muted)";
    } else if (isLagging) {
      tag = t("badge.fibLag"); tagBg = "var(--warn)"; tagFg = "#090d14";
    }
    if (tag) {
      const tw = Math.max(46, [...tag].reduce((w, ch) => w + (ch.charCodeAt(0) > 127 ? 10 : 5.8), 0) + 12);
      const tx = p.x + W / 2 - tw - 6;
      const ty = p.y - H / 2 - 8;
      g.appendChild(svgEl("rect", {
        x: tx, y: ty, width: tw, height: 15, rx: 7, fill: tagBg, stroke: "var(--border)", "stroke-width": 0.6,
      }));
      g.appendChild(svgEl("text", {
        x: tx + tw / 2, y: ty + 7.5, fill: tagFg, class: "topo-node-badge",
      }, tag));
    }

    // Hop order circle when highlighting a primary path
    if (isOnPath) {
      const hx = p.x - W / 2 + 2;
      const hy = p.y - H / 2 + 2;
      g.appendChild(svgEl("circle", { cx: hx, cy: hy, r: 9.5, class: "topo-hop-badge" }));
      g.appendChild(svgEl("text", { x: hx, y: hy, class: "topo-hop-num" }, String(hopOrder.get(n.node_id))));
    }

    g.addEventListener("click", (ev) => {
      ev.stopPropagation();
      callbacks.onSelectNode(n.node_id);
    });
    nodesLayer.appendChild(g);
  }
  svg.appendChild(nodesLayer);

  svg.onclick = () => callbacks.onClearSelection();
}
