import { AuthRequiredError, getToken, setToken, clearToken, getTopology, getEvents, getHistory, postDrain } from "./api.js";
import {
  clearEl, el, pill, pairKey,
  formatBps, formatMs, formatPct, formatUptime, formatClock, formatAgo,
  nodeName, formatHopChain, classifyEvent, edgeMetricMap, buildPathBreakdown,
} from "./format.js";
import { renderTopology } from "./topology.js";
import { renderLineChart } from "./charts.js";
import { initLang, getLang, toggleLang, t, applyStaticI18n } from "./i18n.js";

const state = {
  topology: null,
  events: [],
  historyTotal: null,
  historyPair: null,
  historyWindow: 1800,
  chartMetric: "rtt", // rtt | bw | loss
  nodeMap: new Map(),
  edgeMap: new Map(),
  onlineSet: new Set(),
  suspectSet: new Set(),
  autoDrainSet: new Set(),
  backupNodeSet: new Set(),

  selection: null, // null | {type:"node",id} | {type:"link",key} | {type:"path",key}
  activeTab: "paths",
  filterText: "",
  eventFilter: "all",
  sortCol: "",
  sortAsc: true,
  pollMs: 5000,
  timer: null,
  inFlight: false,
  pendingDrain: null,
};

const dom = {
  ctrlMeta: document.getElementById("ctrl-meta"),
  haBadge: document.getElementById("ha-badge"),
  liveBadge: document.getElementById("live-badge"),
  liveLabel: document.getElementById("live-label"),
  pollSelect: document.getElementById("poll-interval"),
  btnRefresh: document.getElementById("btn-refresh"),
  btnLang: document.getElementById("btn-lang"),
  btnTheme: document.getElementById("btn-theme"),
  btnLogout: document.getElementById("btn-logout"),
  errorBanner: document.getElementById("error-banner"),

  kpiNodes: document.getElementById("kpi-nodes"),
  kpiNodesSub: document.getElementById("kpi-nodes-sub"),
  kpiLinks: document.getElementById("kpi-links"),
  kpiLinksSub: document.getElementById("kpi-links-sub"),
  kpiEpoch: document.getElementById("kpi-epoch"),
  kpiEpochSub: document.getElementById("kpi-epoch-sub"),
  kpiBw: document.getElementById("kpi-bw"),
  kpiBwSub: document.getElementById("kpi-bw-sub"),

  pathSelect: document.getElementById("path-select"),
  btnResetView: document.getElementById("btn-reset-view"),
  topoSvg: document.getElementById("topology-svg"),

  inspectorTitle: document.getElementById("inspector-title"),
  inspectorBody: document.getElementById("inspector-body"),
  btnClearSel: document.getElementById("btn-clear-selection"),

  tabs: Array.from(document.querySelectorAll(".tab")),
  tableFilter: document.getElementById("table-filter"),
  eventFilter: document.getElementById("event-filter"),
  tabContent: document.getElementById("tab-content"),

  authModal: document.getElementById("auth-modal"),
  authForm: document.getElementById("auth-form"),
  authInput: document.getElementById("auth-token-input"),
  authError: document.getElementById("auth-error"),

  drainModal: document.getElementById("drain-modal"),
  drainForm: document.getElementById("drain-form"),
  drainTitle: document.getElementById("drain-title"),
  drainDesc: document.getElementById("drain-desc"),
  drainReason: document.getElementById("drain-reason-input"),
  drainError: document.getElementById("drain-error"),
  drainCancel: document.getElementById("drain-cancel"),
  drainSubmit: document.getElementById("drain-submit"),
};

function setLiveStatus(kind, label) {
  dom.liveBadge.className = `live-badge ${kind}`;
  dom.liveLabel.textContent = label;
}

function showError(msg) {
  if (!msg) {
    dom.errorBanner.classList.add("hidden");
    dom.errorBanner.textContent = "";
    return;
  }
  dom.errorBanner.textContent = msg;
  dom.errorBanner.classList.remove("hidden");
}

function syncThemeButton() {
  const cur = document.documentElement.getAttribute("data-theme") || "dark";
  dom.btnTheme.textContent = cur === "dark" ? t("btn.themeLight") : t("btn.themeDark");
}

function syncLangButton() {
  dom.btnLang.textContent = getLang() === "zh-CN" ? "EN" : "中文";
}

function initTheme() {
  let saved = "dark";
  try { saved = window.localStorage.getItem("quiver_theme") || "dark"; } catch {}
  document.documentElement.setAttribute("data-theme", saved);
  syncThemeButton();
}

function indexTopology(topo) {
  state.nodeMap = new Map();
  for (const n of topo.nodes || []) state.nodeMap.set(n.node_id, n);
  state.edgeMap = edgeMetricMap(topo.links || []);
  state.onlineSet = new Set(topo.online_nodes || []);
  state.suspectSet = new Set(topo.suspected_nodes || []);
  state.autoDrainSet = new Set(topo.auto_drained_nodes || []);

  state.backupNodeSet = new Set();
  if (state.selection?.type === "path") {
    const p = (topo.paths || []).find((x) => pairKey(x.src_node, x.dst_node) === state.selection.key);
    if (p) {
      state.backupNodeSet.add(p.src_node);
      for (const id of p.backup || []) state.backupNodeSet.add(id);
    }
  }
}

async function fetchAll() {
  if (state.inFlight) return;
  state.inFlight = true;
  try {
    const pairParam = state.selection?.type === "link" ? state.selection.key : "";
    const [topo, evResp, histResp] = await Promise.all([
      getTopology(),
      getEvents(),
      getHistory(state.historyWindow, pairParam),
    ]);
    state.topology = topo;
    state.events = evResp?.events || [];
    state.historyTotal = histResp?.total || [];
    state.historyPair = pairParam ? (histResp?.series || {}) : null;

    indexTopology(topo);
    dom.authModal.classList.add("hidden");
    dom.btnLogout.classList.toggle("hidden", !getToken());
    showError("");
    setLiveStatus("ok", t("live.ok", { time: formatClock(Date.now() / 1000) }));
    renderAll();
  } catch (err) {
    if (err instanceof AuthRequiredError) {
      setLiveStatus("err", t("live.auth"));
      dom.authModal.classList.remove("hidden");
      dom.authInput.focus();
      return;
    }
    setLiveStatus("err", t("live.err"));
    showError(t("err.refresh", { msg: err.message }));
  } finally {
    state.inFlight = false;
  }
}

async function fetchPairHistoryOnly() {
  if (state.selection?.type !== "link") return;
  try {
    const resp = await getHistory(state.historyWindow, state.selection.key);
    state.historyTotal = resp?.total || [];
    state.historyPair = resp?.series || {};
    renderInspector();
  } catch (err) {
    if (err instanceof AuthRequiredError) {
      dom.authModal.classList.remove("hidden");
    }
  }
}

function schedulePoll() {
  if (state.timer) {
    clearInterval(state.timer);
    state.timer = null;
  }
  if (state.pollMs > 0) {
    state.timer = setInterval(fetchAll, state.pollMs);
  }
}

function renderAll() {
  if (!state.topology) return;
  renderHeaderAndKPIs();
  renderPathDropdown();
  renderTopology(dom.topoSvg, state, {
    onSelectNode: (id) => select({ type: "node", id }),
    onSelectLink: (key) => select({ type: "link", key }),
    onClearSelection: () => select(null),
  });
  renderInspector();
  renderActiveTab();
}

function isStandbyController() {
  const ha = state.topology?.ha;
  return Boolean(ha?.enabled && ha.role === "standby");
}

function standbyDrainTooltip() {
  const leader = state.topology?.ha?.leader_id || "—";
  return t("drain.standbyTip", { leader });
}

function renderHeaderAndKPIs() {
  const topo = state.topology;
  const ver = topo.controller_version || "dev";
  const commit = topo.controller_commit && topo.controller_commit !== "none" ? ` (${topo.controller_commit})` : "";
  const up = formatUptime(topo.controller_started_at);
  dom.ctrlMeta.textContent = t("brand.meta", { ver, commit, uptime: up });

  const ha = topo.ha;
  if (ha?.enabled) {
    const isLeader = ha.role === "leader";
    const hasDrift = Boolean(ha.config_drift);
    const roleLabel = t(isLeader ? "ha.leader" : "ha.standby");
    dom.haBadge.className = `ha-badge ${isLeader ? "leader" : "standby"}${hasDrift ? " drift" : ""}`;
    dom.haBadge.textContent = hasDrift ? t("ha.driftBadge", { role: roleLabel }) : roleLabel;
    const shortCfg = ha.config_hash ? ha.config_hash.slice(0, 8) : "—";
    dom.haBadge.title = `${t("ha.badgeTip", {
      id: ha.id || "—",
      role: ha.role,
      term: ha.term || 0,
      leader: ha.leader_id || "—",
    })} · ${t("ha.cfgHash", { hash: shortCfg })}`;
  } else {
    dom.haBadge.className = "ha-badge hidden";
    dom.haBadge.textContent = "";
    dom.haBadge.title = "";
  }

  const nodes = topo.nodes || [];
  const onlineCount = state.onlineSet.size;
  const drainedCount = nodes.filter((n) => n.drain).length;
  const suspectCount = state.suspectSet.size;
  dom.kpiNodes.textContent = `${onlineCount} / ${nodes.length}`;
  const nParts = [];
  if (drainedCount) nParts.push(t("kpi.drainedCount", { n: drainedCount }));
  if (suspectCount) nParts.push(t("kpi.suspectCount", { n: suspectCount }));
  const offlineCount = Math.max(0, nodes.length - onlineCount);
  if (offlineCount) nParts.push(t("kpi.offlineCount", { n: offlineCount }));
  dom.kpiNodesSub.textContent = nParts.length ? nParts.join(" · ") : t("kpi.allHealthy");

  let totalLinks = 0, upLinks = 0, v4Up = 0, v6Up = 0, txSum = 0, rxSum = 0;
  for (const rep of topo.links || []) {
    for (const m of rep.links || []) {
      totalLinks++;
      txSum += m.tx_bps || 0;
      rxSum += m.rx_bps || 0;
      if (m.up) {
        upLinks++;
        if ((m.family || "v4") === "v6") v6Up++;
        else v4Up++;
      }
    }
  }
  dom.kpiLinks.textContent = `${upLinks} / ${totalLinks}`;
  dom.kpiLinksSub.textContent = t("kpi.linksSub", { v4: v4Up, v6: v6Up });

  const epoch = topo.epoch || 0;
  const ackMap = topo.ack_epochs || {};
  const pushedMap = topo.pushed_epochs || {};
  const edgeNodes = nodes.filter((n) => Array.isArray(n.prefixes) && n.prefixes.length > 0);
  const converged = edgeNodes.filter((n) => {
    if (!state.onlineSet.has(n.node_id)) return false;
    const ack = ackMap[String(n.node_id)] || ackMap[n.node_id] || 0;
    const pushed = pushedMap[String(n.node_id)] || pushedMap[n.node_id] || 0;
    return pushed > 0 ? ack >= pushed : ack >= epoch;
  }).length;
  dom.kpiEpoch.textContent = `${converged} / ${edgeNodes.length}`;
  dom.kpiEpoch.title = t("kpi.fibTip", { converged, total: edgeNodes.length, epoch });
  dom.kpiEpochSub.textContent = t("kpi.fibEpoch", { epoch });

  dom.kpiBw.textContent = formatBps(txSum + rxSum);
  dom.kpiBwSub.textContent = t("kpi.bwSub", { tx: formatBps(txSum), rx: formatBps(rxSum) });
}

function renderPathDropdown() {
  const paths = state.topology.paths || [];
  const cur = state.selection?.type === "path" ? state.selection.key : "";
  clearEl(dom.pathSelect);
  dom.pathSelect.appendChild(el("option", { value: "", text: t("topo.selectPath") }));
  for (const p of paths) {
    const key = pairKey(p.src_node, p.dst_node);
    const opt = el("option", {
      value: key,
      text: `${nodeName(state.nodeMap, p.src_node)} ↔ ${nodeName(state.nodeMap, p.dst_node)} (${p.cost.toFixed(1)})`,
    });
    if (key === cur) opt.selected = true;
    dom.pathSelect.appendChild(opt);
  }
}

function select(sel) {
  state.selection = sel;
  if (state.topology) indexTopology(state.topology);
  dom.btnClearSel.classList.toggle("hidden", !sel);
  if (sel?.type === "link") {
    state.historyPair = null;
    renderAll();
    fetchPairHistoryOnly();
    return;
  }
  renderAll();
}

function openDrainModal(node, drain) {
  state.pendingDrain = { node, drain };
  dom.drainTitle.textContent = drain
    ? t("drain.titleOn", { name: node.name, id: node.node_id })
    : t("drain.titleOff", { name: node.name, id: node.node_id });
  dom.drainDesc.textContent = drain ? t("drain.descOn") : t("drain.descOff");
  dom.drainReason.value = "";
  dom.drainError.classList.add("hidden");
  dom.drainSubmit.textContent = drain ? t("btn.drainNode") : t("btn.undrainNode");
  dom.drainSubmit.className = drain ? "btn btn-warn" : "btn btn-ok";
  dom.drainModal.classList.remove("hidden");
  dom.drainReason.focus();
}

function makeWindowSegmented(onChange) {
  const seg = el("div", { class: "seg" });
  for (const [sec, label] of [[900, "15m"], [1800, "30m"], [3600, "1h"]]) {
    const btn = el("button", {
      type: "button",
      class: state.historyWindow === sec ? "active" : "",
      text: label,
      onClick: () => {
        state.historyWindow = sec;
        onChange();
      },
    });
    seg.appendChild(btn);
  }
  return seg;
}

function renderInspector() {
  clearEl(dom.inspectorBody);
  const sel = state.selection;
  if (!sel) {
    dom.inspectorTitle.textContent = t("insp.overview");
    renderClusterInspector();
  } else if (sel.type === "node") {
    const n = state.nodeMap.get(sel.id);
    dom.inspectorTitle.textContent = n ? `${n.name} (#${n.node_id})` : t("insp.nodeFallback", { id: sel.id });
    renderNodeInspector(n);
  } else if (sel.type === "link") {
    const [aStr, bStr] = sel.key.split("-");
    const a = Number(aStr), b = Number(bStr);
    dom.inspectorTitle.textContent = `${nodeName(state.nodeMap, a)} ↔ ${nodeName(state.nodeMap, b)}`;
    renderLinkInspector(a, b);
  } else if (sel.type === "path") {
    const p = (state.topology.paths || []).find((x) => pairKey(x.src_node, x.dst_node) === sel.key);
    dom.inspectorTitle.textContent = p
      ? t("insp.pathTitle", { a: nodeName(state.nodeMap, p.src_node), b: nodeName(state.nodeMap, p.dst_node) })
      : t("insp.pathFallback");
    renderPathInspector(p);
  }
}

function renderClusterInspector() {
  const topo = state.topology;

  const ha = topo.ha;
  if (ha?.enabled) {
    const roleLabel = t(ha.role === "leader" ? "ha.leader" : "ha.standby");
    dom.inspectorBody.appendChild(el("div", { class: "section-title", text: t("ha.section", { role: roleLabel, term: ha.term || 0 }) }));
    const metaParts = [t("ha.quorumMeta", {
      id: ha.id || "—",
      prio: ha.priority ?? 0,
      quorum: ha.quorum || 0,
      leader: ha.leader_id || "—",
    })];
    const localShort = ha.config_hash ? ha.config_hash.slice(0, 8) : "";
    if (localShort) {
      metaParts.push(t("ha.cfgHash", { hash: localShort }));
    }
    const metaEl = el("div", {
      class: "mono muted",
      text: metaParts.join(" · "),
    });
    if (ha.config_hash) {
      metaEl.title = ha.config_hash;
    }
    dom.inspectorBody.appendChild(metaEl);

    const driftedPeers = (ha.peers || []).filter((p) => p.config_drift).map((p) => p.id);
    if (ha.config_drift && driftedPeers.length) {
      dom.inspectorBody.appendChild(el("div", {
        class: "ha-drift-warn",
        text: t("ha.driftBanner", { peers: driftedPeers.join(", ") }),
      }));
    }

    const haList = el("div", { class: "ha-list" });
    haList.appendChild(el("div", { class: "ha-row" },
      el("span", { class: "mono", text: `${ha.id || "—"} (${t("ha.self")})` }),
      el("span", null, pill(roleLabel, ha.role === "leader" ? "ok" : "warn")),
    ));
    for (const p of ha.peers || []) {
      const peerLabel = p.id === ha.leader_id ? t("ha.leader") : t(p.healthy ? "ha.healthy" : "ha.unreachable");
      const peerTone = !p.healthy ? "bad" : (p.id === ha.leader_id ? "ok" : "accent");
      const badges = el("span");
      if (p.config_drift) {
        const dp = pill(t("ha.drift"), "bad");
        dp.title = t("ha.peerDriftTip", {
          peer: (p.config_hash || "—").slice(0, 12),
          local: (ha.config_hash || "—").slice(0, 12),
        });
        badges.appendChild(dp);
      }
      badges.appendChild(pill(peerLabel, peerTone));
      const row = el("div", { class: "ha-row" },
        el("span", { class: "mono", text: `${p.id} · p${p.priority ?? 0}` }),
        badges,
      );
      if (p.config_hash) {
        row.title = t("ha.peerHashTip", { hash: p.config_hash });
      }
      haList.appendChild(row);
    }
    dom.inspectorBody.appendChild(haList);
  }

  // 1h cluster throughput chart
  const chartBox = el("div", { class: "chart-box" });
  chartBox.appendChild(el("div", { class: "chart-toolbar" },
    el("span", { class: "muted", text: t("insp.clusterBw") }),
    makeWindowSegmented(() => fetchAll()),
  ));
  dom.inspectorBody.appendChild(chartBox);
  const pts = state.historyTotal || [];
  renderLineChart(chartBox, {
    formatY: (v) => formatBps(v),
    series: [
      { label: t("th.tx"), color: "#38bdf8", area: true, points: pts.map((p) => ({ ts: p.ts, val: p.tx_bps })) },
      { label: t("th.rx"), color: "#22c55e", area: true, points: pts.map((p) => ({ ts: p.ts, val: p.rx_bps })) },
    ],
  });

  // PCE policy summary
  const pol = topo.policy || {};
  dom.inspectorBody.appendChild(el("div", { class: "section-title", text: t("insp.pcePolicy") }));
  dom.inspectorBody.appendChild(el("div", { class: "kv-grid" },
    el("div", { class: "kv-item" }, el("div", { class: "kv-k", text: t("insp.weights") }),
      el("div", { class: "kv-v", text: `${pol.tail_weight ?? 0.5} / ${pol.jitter_weight ?? 1} / ${pol.loss_weight ?? 50} / ${pol.load_weight ?? 20}` })),
    el("div", { class: "kv-item" }, el("div", { class: "kv-k", text: t("insp.maxLoss") }),
      el("div", { class: "kv-v", text: `${pol.max_loss_pct ?? 10}%` })),
    el("div", { class: "kv-item" }, el("div", { class: "kv-k", text: t("insp.hysteresis") }),
      el("div", { class: "kv-v", text: `${Math.round((pol.hysteresis_ratio ?? 0.3) * 100)}%` })),
    el("div", { class: "kv-item" }, el("div", { class: "kv-k", text: t("insp.holdConfirm") }),
      el("div", { class: "kv-v", text: `${pol.hold_down_sec ?? 60}s / ${pol.degrade_confirm_sec ?? 30}s` })),
  ));

  // Path policies
  const pps = topo.path_policies || [];
  dom.inspectorBody.appendChild(el("div", { class: "section-title", text: t("insp.srtePolicies", { n: pps.length }) }));
  if (!pps.length) {
    dom.inspectorBody.appendChild(el("div", { class: "muted", text: t("insp.noPolicies") }));
  } else {
    const box = el("div", { class: "policy-box" });
    for (const pp of pps) {
      const desc = [];
      if (pp.via?.length) desc.push(`via ${pp.via.map((id) => nodeName(state.nodeMap, id)).join(",")}`);
      if (pp.avoid?.length) desc.push(`avoid ${pp.avoid.map((id) => nodeName(state.nodeMap, id)).join(",")}`);
      box.appendChild(el("div", { class: "policy-row" },
        el("span", { class: "mono", text: `${nodeName(state.nodeMap, pp.src_node)} ↔ ${nodeName(state.nodeMap, pp.dst_node)}` }),
        el("span", null, el("span", { class: "muted", text: `${desc.join(" · ")} ` }), pill(pp.mode || "prefer", pp.mode === "strict" ? "purple" : "accent")),
      ));
    }
    dom.inspectorBody.appendChild(box);
  }
}

function renderNodeInspector(n) {
  if (!n) return;
  const topo = state.topology;
  const online = state.onlineSet.has(n.node_id);
  const suspect = state.suspectSet.has(n.node_id);
  const autoDrained = state.autoDrainSet.has(n.node_id);
  const meta = (topo.agent_meta || {})[String(n.node_id)] || (topo.agent_meta || {})[n.node_id] || null;
  const ackEp = (topo.ack_epochs || {})[String(n.node_id)] ?? (topo.ack_epochs || {})[n.node_id] ?? 0;
  const pushedEp = (topo.pushed_epochs || {})[String(n.node_id)] ?? (topo.pushed_epochs || {})[n.node_id] ?? 0;
  const epochDisplay = pushedEp > 0 && ackEp < pushedEp ? `${ackEp} / ${pushedEp}` : (ackEp ? String(ackEp) : "—");

  const badges = el("div");
  badges.appendChild(pill(t(online ? "pill.online" : "pill.offline"), online ? "ok" : "bad"));
  badges.appendChild(pill(t(`role.${n.role}`), n.role === "relay" ? "purple" : "accent"));
  if (n.standby) badges.appendChild(pill(t("pill.standby"), "dim"));
  if (n.no_transit) badges.appendChild(pill(t("pill.noTransit"), "dim"));
  if (n.drain) badges.appendChild(pill(t(autoDrained ? "pill.autoDrain" : "pill.drain"), "warn"));
  if (suspect) badges.appendChild(pill(t("pill.suspect"), "bad"));
  dom.inspectorBody.appendChild(badges);

  dom.inspectorBody.appendChild(el("div", { class: "kv-grid" },
    el("div", { class: "kv-item" }, el("div", { class: "kv-k", text: t("insp.agentVer") }), el("div", { class: "kv-v", text: meta?.version || "—" })),
    el("div", { class: "kv-item" }, el("div", { class: "kv-k", text: t("insp.sessionUptime") }), el("div", { class: "kv-v", text: meta?.connected_at ? formatUptime(meta.connected_at) : "—" })),
    el("div", { class: "kv-item" }, el("div", { class: "kv-k", text: t("insp.epV4") }), el("div", { class: "kv-v", text: n.endpoint || "—" })),
    el("div", { class: "kv-item" }, el("div", { class: "kv-k", text: t("insp.epV6") }), el("div", { class: "kv-v", text: n.endpoint_v6 || "—" })),
    el("div", { class: "kv-item" }, el("div", { class: "kv-k", text: t("insp.ackEpoch") }), el("div", { class: "kv-v", text: epochDisplay })),
    el("div", { class: "kv-item" }, el("div", { class: "kv-k", text: t("insp.capQuota") }),
      el("div", { class: "kv-v", text: `${n.max_transit_bps ? formatBps(n.max_transit_bps) : "∞"} / +${n.quota_penalty || 0}` })),
  ));

  if (n.prefixes?.length) {
    dom.inspectorBody.appendChild(el("div", { class: "section-title", text: t("insp.prefixes") }));
    dom.inspectorBody.appendChild(el("div", { class: "mono muted", text: n.prefixes.join(", ") }));
  }

  // Paths involving this node (shown from this node's perspective)
  const paths = (topo.paths || []).filter((p) => p.src_node === n.node_id || p.dst_node === n.node_id);
  if (paths.length) {
    dom.inspectorBody.appendChild(el("div", { class: "section-title", text: t("insp.routes", { n: paths.length }) }));
    const list = el("div", { class: "hop-list" });
    for (const p of paths) {
      let peerID, fwd, bkp;
      if (p.src_node === n.node_id) {
        peerID = p.dst_node;
        fwd = p.primary || [];
        bkp = p.backup || [];
      } else {
        peerID = p.src_node;
        fwd = p.primary ? [...p.primary.slice(0, -1).reverse(), p.src_node] : [];
        bkp = p.backup ? [...p.backup.slice(0, -1).reverse(), p.src_node] : [];
      }
      const row = el("div", {
        class: "hop-row",
        onClick: () => select({ type: "path", key: pairKey(p.src_node, p.dst_node) }),
      });
      row.appendChild(el("div", { class: "hop-row-top" },
        el("span", { text: `→ ${nodeName(state.nodeMap, peerID)}` }),
        el("span", { class: "mono muted", text: t("insp.costVal", { cost: p.cost.toFixed(1) }) }),
      ));
      row.appendChild(el("div", { class: "hop-row-sub", text: `pri: ${formatHopChain(state.nodeMap, n.node_id, fwd)}` }));
      if (bkp.length) {
        row.appendChild(el("div", { class: "hop-row-sub", text: `bkp: ${formatHopChain(state.nodeMap, n.node_id, bkp)}` }));
      }
      list.appendChild(row);
    }
    dom.inspectorBody.appendChild(list);
  }

  // Drain / Undrain action
  const actions = el("div", { class: "action-bar" });
  const standby = isStandbyController();
  const btn = el("button", {
    type: "button",
    class: n.drain ? "btn btn-ok" : "btn btn-warn",
    text: n.drain ? t("btn.undrainNode") : t("btn.drainNode"),
    title: standby ? standbyDrainTooltip() : "",
    onClick: () => openDrainModal(n, !n.drain),
  });
  if (standby) btn.disabled = true;
  actions.appendChild(btn);
  dom.inspectorBody.appendChild(actions);
}

function renderLinkInspector(a, b) {
  const topo = state.topology;
  const pk = pairKey(a, b);
  const activeFam = (topo.active_families || {})[pk] || "v4";
  const na = nodeName(state.nodeMap, a);
  const nb = nodeName(state.nodeMap, b);

  // Dual-stack v4 vs v6 cards
  const famGrid = el("div", { class: "fam-grid" });
  for (const fam of ["v4", "v6"]) {
    const ab = state.edgeMap.get(`${a}-${b}-${fam}`);
    const ba = state.edgeMap.get(`${b}-${a}-${fam}`);
    if (!ab && !ba) continue;
    const isAct = activeFam === fam;
    const up = (!ab || ab.up) && (!ba || ba.up);
    const p50 = Math.max(ab?.rtt_p50_ms || 0, ba?.rtt_p50_ms || 0);
    const p95 = Math.max(ab?.rtt_p95_ms || 0, ba?.rtt_p95_ms || 0);
    const jit = Math.max(ab?.jitter_ms || 0, ba?.jitter_ms || 0);
    const loss = Math.max(ab?.loss_pct || 0, ba?.loss_pct || 0);
    const tx = (ab?.tx_bps || 0) + (ba?.tx_bps || 0);
    const rx = (ab?.rx_bps || 0) + (ba?.rx_bps || 0);

    const card = el("div", { class: `fam-card${isAct ? " active" : ""}` });
    card.appendChild(el("div", { class: "fam-card-head" },
      el("strong", { class: "mono", text: fam.toUpperCase() }),
      el("span", null, pill(t(up ? "pill.up" : "pill.down"), up ? "ok" : "bad"), isAct ? pill(t("pill.active"), "accent") : null),
    ));
    card.appendChild(el("div", { class: "fam-card-stat" }, el("span", { class: "muted", text: "RTT P50" }), el("span", { text: formatMs(p50) })));
    card.appendChild(el("div", { class: "fam-card-stat" }, el("span", { class: "muted", text: "RTT P95" }), el("span", { text: formatMs(p95) })));
    card.appendChild(el("div", { class: "fam-card-stat" }, el("span", { class: "muted", text: t("th.jitter") }), el("span", { text: formatMs(jit) })));
    card.appendChild(el("div", { class: "fam-card-stat" }, el("span", { class: "muted", text: t("th.loss") }), el("span", { text: formatPct(loss) })));
    card.appendChild(el("div", { class: "fam-card-stat" }, el("span", { class: "muted", text: "Tx / Rx" }), el("span", { text: `${formatBps(tx)} / ${formatBps(rx)}` })));
    famGrid.appendChild(card);
  }
  dom.inspectorBody.appendChild(famGrid);

  // Trend chart
  const chartBox = el("div", { class: "chart-box" });
  const metricSeg = el("div", { class: "seg" });
  for (const [key, label] of [["rtt", t("chart.rtt")], ["bw", t("chart.bw")], ["loss", t("chart.loss")]]) {
    metricSeg.appendChild(el("button", {
      type: "button",
      class: state.chartMetric === key ? "active" : "",
      text: label,
      onClick: () => { state.chartMetric = key; renderInspector(); },
    }));
  }
  chartBox.appendChild(el("div", { class: "chart-toolbar" },
    metricSeg,
    makeWindowSegmented(() => fetchPairHistoryOnly()),
  ));
  dom.inspectorBody.appendChild(chartBox);

  const seriesMap = state.historyPair;
  if (!seriesMap) {
    chartBox.appendChild(el("div", { class: "chart-empty", text: t("chart.loading") }));
  } else {
    const sList = [];
    const k4 = `${a}-${b}-v4`;
    const k6 = `${a}-${b}-v6`;
    const r4 = `${b}-${a}-v4`;
    const r6 = `${b}-${a}-v6`;
    const p4 = seriesMap[k4] || seriesMap[r4] || [];
    const p6 = seriesMap[k6] || seriesMap[r6] || [];

    if (state.chartMetric === "rtt") {
      if (p4.length) {
        sList.push({ label: "v4 P50", color: "#38bdf8", points: p4.map((p) => ({ ts: p.ts, val: p.rtt_p50_ms })) });
        sList.push({ label: "v4 P95", color: "#38bdf8", dashed: true, points: p4.map((p) => ({ ts: p.ts, val: p.rtt_p95_ms })) });
      }
      if (p6.length) {
        sList.push({ label: "v6 P50", color: "#a78bfa", points: p6.map((p) => ({ ts: p.ts, val: p.rtt_p50_ms })) });
        sList.push({ label: "v6 P95", color: "#a78bfa", dashed: true, points: p6.map((p) => ({ ts: p.ts, val: p.rtt_p95_ms })) });
      }
      renderLineChart(chartBox, { series: sList, formatY: (v) => `${v.toFixed(1)}ms` });
    } else if (state.chartMetric === "bw") {
      if (p4.length) {
        sList.push({ label: `v4 ${na}→${nb}`, color: "#38bdf8", area: true, points: p4.map((p) => ({ ts: p.ts, val: p.tx_bps })) });
        sList.push({ label: `v4 ${nb}→${na}`, color: "#22c55e", points: p4.map((p) => ({ ts: p.ts, val: p.rx_bps })) });
      }
      if (p6.length) {
        sList.push({ label: `v6 ${na}→${nb}`, color: "#a78bfa", dashed: true, points: p6.map((p) => ({ ts: p.ts, val: p.tx_bps })) });
      }
      renderLineChart(chartBox, { series: sList, formatY: (v) => formatBps(v) });
    } else {
      if (p4.length) {
        sList.push({ label: `v4 ${t("chart.lossPct")}`, color: "#ef4444", points: p4.map((p) => ({ ts: p.ts, val: p.loss_pct })) });
        sList.push({ label: `v4 ${t("chart.jitter")}`, color: "#f59e0b", dashed: true, points: p4.map((p) => ({ ts: p.ts, val: p.jitter_ms })) });
      }
      if (p6.length) {
        sList.push({ label: `v6 ${t("chart.lossPct")}`, color: "#ec4899", points: p6.map((p) => ({ ts: p.ts, val: p.loss_pct })) });
      }
      renderLineChart(chartBox, { series: sList, formatY: (v) => v.toFixed(2) });
    }
  }

  // Per-direction quick stats
  dom.inspectorBody.appendChild(el("div", { class: "section-title", text: t("insp.directions") }));
  const dirs = el("div", { class: "hop-list" });
  for (const [from, to] of [[a, b], [b, a]]) {
    for (const fam of ["v4", "v6"]) {
      const m = state.edgeMap.get(`${from}-${to}-${fam}`);
      if (!m) continue;
      dirs.appendChild(el("div", { class: "hop-row" },
        el("div", { class: "hop-row-top" },
          el("span", { text: `${nodeName(state.nodeMap, from)} → ${nodeName(state.nodeMap, to)} (${fam})` }),
          pill(t(m.up ? "pill.up" : "pill.down"), m.up ? "ok" : "bad"),
        ),
        el("div", { class: "hop-row-sub", text: `p50=${formatMs(m.rtt_p50_ms)} p95=${formatMs(m.rtt_p95_ms)} jit=${formatMs(m.jitter_ms)} loss=${formatPct(m.loss_pct)}` }),
      ));
    }
  }
  dom.inspectorBody.appendChild(dirs);
}

function renderPathInspector(p) {
  if (!p) return;
  const topo = state.topology;
  const bd = buildPathBreakdown(p.src_node, p.primary, state.edgeMap, state.nodeMap, topo.active_families, topo.policy);

  dom.inspectorBody.appendChild(el("div", { class: "kv-grid" },
    el("div", { class: "kv-item" }, el("div", { class: "kv-k", text: t("insp.primaryCost") }), el("div", { class: "kv-v", text: p.cost.toFixed(2) })),
    el("div", { class: "kv-item" }, el("div", { class: "kv-k", text: t("insp.hops") }), el("div", { class: "kv-v", text: String((p.primary || []).length) })),
  ));

  dom.inspectorBody.appendChild(el("div", { class: "section-title", text: t("insp.primaryPath") }));
  dom.inspectorBody.appendChild(el("div", { class: "mono", text: formatHopChain(state.nodeMap, p.src_node, p.primary) }));

  dom.inspectorBody.appendChild(el("div", { class: "section-title", text: t("insp.backupPath") }));
  dom.inspectorBody.appendChild(el("div", { class: "mono muted", text: p.backup?.length ? formatHopChain(state.nodeMap, p.src_node, p.backup) : t("insp.noBackup") }));

  const pp = (topo.path_policies || []).find((x) => pairKey(x.src_node, x.dst_node) === pairKey(p.src_node, p.dst_node));
  if (pp) {
    dom.inspectorBody.appendChild(el("div", { class: "section-title", text: t("insp.matchedPolicy") }));
    const bits = [];
    if (pp.via?.length) bits.push(`via ${pp.via.map((id) => nodeName(state.nodeMap, id)).join(" → ")}`);
    if (pp.avoid?.length) bits.push(`avoid ${pp.avoid.map((id) => nodeName(state.nodeMap, id)).join(", ")}`);
    dom.inspectorBody.appendChild(el("div", null, pill(pp.mode || "prefer", pp.mode === "strict" ? "purple" : "accent"), el("span", { class: "mono", text: bits.join(" · ") })));
  }

  dom.inspectorBody.appendChild(el("div", { class: "section-title", text: t("insp.hopBreakdown") }));
  const list = el("div", { class: "hop-list" });
  for (const h of bd.hops) {
    const row = el("div", {
      class: "hop-row",
      onClick: () => select({ type: "link", key: pairKey(h.from, h.to) }),
    });
    row.appendChild(el("div", { class: "hop-row-top" },
      el("span", { text: `${nodeName(state.nodeMap, h.from)} → ${nodeName(state.nodeMap, h.to)} (${h.family})` }),
      el("span", { class: "mono", text: h.cost.toFixed(2) }),
    ));
    if (h.info) {
      const parts = [
        `rtt=${h.info.rtt.toFixed(1)}`,
        `tail=+${h.info.tailTerm.toFixed(1)}`,
        `jit=+${h.info.jitterTerm.toFixed(1)}`,
        `loss=+${h.info.lossTerm.toFixed(1)}`,
        `load=+${h.info.loadTerm.toFixed(1)}`,
      ];
      if (h.quota) parts.push(`quota=+${h.quota}`);
      row.appendChild(el("div", { class: "hop-row-sub", text: parts.join(" · ") }));
    }
    list.appendChild(row);
  }
  dom.inspectorBody.appendChild(list);
}

function renderActiveTab() {
  clearEl(dom.tabContent);
  dom.eventFilter.classList.toggle("hidden", state.activeTab !== "events");
  if (state.activeTab === "paths") renderPathsTable();
  else if (state.activeTab === "links") renderLinksTable();
  else if (state.activeTab === "nodes") renderNodesTable();
  else if (state.activeTab === "events") renderEventsTable();
}

function renderPathsTable() {
  const topo = state.topology;
  const q = state.filterText.trim().toLowerCase();
  const rows = (topo.paths || []).filter((p) => {
    if (!q) return true;
    const text = `${formatHopChain(state.nodeMap, p.src_node, p.primary)} ${formatHopChain(state.nodeMap, p.src_node, p.backup)}`.toLowerCase();
    return text.includes(q);
  });

  if (!rows.length) {
    dom.tabContent.appendChild(el("div", { class: "empty-state", text: t("empty.paths") }));
    return;
  }

  const table = el("table", { class: "data-table" });
  table.appendChild(el("thead", null, el("tr", null,
    el("th", { text: t("th.pair") }),
    el("th", { text: t("th.primary") }),
    el("th", { text: t("th.backup") }),
    el("th", { text: t("th.policy") }),
    el("th", { class: "num", text: t("th.cost") }),
  )));
  const tbody = el("tbody");
  for (const p of rows) {
    const pk = pairKey(p.src_node, p.dst_node);
    const pp = (topo.path_policies || []).find((x) => pairKey(x.src_node, x.dst_node) === pk);
    const selected = state.selection?.type === "path" && state.selection.key === pk;
    const tr = el("tr", {
      class: selected ? "selected" : "",
      onClick: () => select({ type: "path", key: pk }),
    });
    tr.appendChild(el("td", { class: "mono", text: `${nodeName(state.nodeMap, p.src_node)} ↔ ${nodeName(state.nodeMap, p.dst_node)}` }));
    tr.appendChild(el("td", { class: "path-chip", text: formatHopChain(state.nodeMap, p.src_node, p.primary) }));
    tr.appendChild(el("td", { class: "path-chip muted", text: p.backup?.length ? formatHopChain(state.nodeMap, p.src_node, p.backup) : "—" }));
    const polCell = el("td");
    if (pp) {
      polCell.appendChild(pill(pp.mode || "prefer", pp.mode === "strict" ? "purple" : "accent"));
      if (pp.via?.length) polCell.appendChild(el("span", { class: "mono muted", text: `via ${pp.via.map((id) => nodeName(state.nodeMap, id)).join(",")}` }));
      if (pp.avoid?.length) polCell.appendChild(el("span", { class: "mono muted", text: ` avoid ${pp.avoid.map((id) => nodeName(state.nodeMap, id)).join(",")}` }));
    } else {
      polCell.textContent = "—";
    }
    tr.appendChild(polCell);
    tr.appendChild(el("td", { class: "num", text: p.cost.toFixed(2) }));
    tbody.appendChild(tr);
  }
  table.appendChild(tbody);
  dom.tabContent.appendChild(table);
}

function sortableHeader(label, col, cls = "") {
  const arrow = state.sortCol === col ? (state.sortAsc ? " ↑" : " ↓") : "";
  return el("th", {
    class: `sortable ${cls}`,
    text: `${label}${arrow}`,
    onClick: () => {
      if (state.sortCol === col) state.sortAsc = !state.sortAsc;
      else { state.sortCol = col; state.sortAsc = col === "link" || col === "family"; }
      renderActiveTab();
    },
  });
}

function renderLinksTable() {
  const topo = state.topology;
  const q = state.filterText.trim().toLowerCase();
  const af = topo.active_families || {};
  let rows = [];
  for (const rep of topo.links || []) {
    for (const m of rep.links || []) {
      const fam = m.family || "v4";
      const pk = pairKey(rep.node_id, m.peer_id);
      const fromName = nodeName(state.nodeMap, rep.node_id);
      const toName = nodeName(state.nodeMap, m.peer_id);
      if (q && !`${fromName} ${toName} ${fam}`.toLowerCase().includes(q)) continue;
      rows.push({
        pk,
        from: rep.node_id,
        to: m.peer_id,
        link: `${fromName} → ${toName}`,
        family: fam,
        active: af[pk] === fam,
        up: m.up,
        p50: m.rtt_p50_ms || 0,
        p95: m.rtt_p95_ms || 0,
        jit: m.jitter_ms || 0,
        loss: m.loss_pct || 0,
        tx: m.tx_bps || 0,
        rx: m.rx_bps || 0,
      });
    }
  }
  if (!rows.length) {
    dom.tabContent.appendChild(el("div", { class: "empty-state", text: t("empty.links") }));
    return;
  }

  if (state.sortCol) {
    const col = state.sortCol;
    const mul = state.sortAsc ? 1 : -1;
    rows.sort((a, b) => {
      const va = a[col], vb = b[col];
      if (typeof va === "string") return va.localeCompare(vb) * mul;
      return ((va || 0) - (vb || 0)) * mul;
    });
  }

  const table = el("table", { class: "data-table" });
  table.appendChild(el("thead", null, el("tr", null,
    sortableHeader(t("th.dirLink"), "link"),
    sortableHeader(t("th.fam"), "family"),
    el("th", { text: t("th.status") }),
    sortableHeader(t("th.p50"), "p50", "num"),
    sortableHeader(t("th.p95"), "p95", "num"),
    sortableHeader(t("th.jitter"), "jit", "num"),
    sortableHeader(t("th.loss"), "loss", "num"),
    sortableHeader(t("th.tx"), "tx", "num"),
    sortableHeader(t("th.rx"), "rx", "num"),
  )));
  const tbody = el("tbody");
  for (const r of rows) {
    const selected = state.selection?.type === "link" && state.selection.key === r.pk;
    const tr = el("tr", {
      class: selected ? "selected" : "",
      onClick: () => select({ type: "link", key: r.pk }),
    });
    tr.appendChild(el("td", { class: "mono", text: r.link }));
    tr.appendChild(el("td", null, pill(r.family, r.active ? "accent" : "dim")));
    tr.appendChild(el("td", null, pill(t(r.up ? "pill.up" : "pill.down"), r.up ? "ok" : "bad")));
    tr.appendChild(el("td", { class: "num", text: formatMs(r.p50) }));
    tr.appendChild(el("td", { class: "num", text: formatMs(r.p95) }));
    tr.appendChild(el("td", { class: "num", text: formatMs(r.jit) }));
    tr.appendChild(el("td", { class: "num", text: formatPct(r.loss) }));
    tr.appendChild(el("td", { class: "num", text: formatBps(r.tx) }));
    tr.appendChild(el("td", { class: "num", text: formatBps(r.rx) }));
    tbody.appendChild(tr);
  }
  table.appendChild(tbody);
  dom.tabContent.appendChild(table);
}

function renderNodesTable() {
  const topo = state.topology;
  const q = state.filterText.trim().toLowerCase();
  const nodes = (topo.nodes || []).filter((n) => {
    if (!q) return true;
    return `${n.node_id} ${n.name} ${n.role} ${(n.prefixes || []).join(" ")}`.toLowerCase().includes(q);
  });
  const table = el("table", { class: "data-table" });
  table.appendChild(el("thead", null, el("tr", null,
    el("th", { text: t("th.id") }),
    el("th", { text: t("th.name") }),
    el("th", { text: t("th.role") }),
    el("th", { text: t("th.state") }),
    el("th", { text: t("th.version") }),
    el("th", { text: t("th.endpoints") }),
    el("th", { text: t("th.prefixes") }),
    el("th", { text: t("th.action") }),
  )));
  const tbody = el("tbody");
  for (const n of nodes) {
    const online = state.onlineSet.has(n.node_id);
    const suspect = state.suspectSet.has(n.node_id);
    const autoDrained = state.autoDrainSet.has(n.node_id);
    const meta = (topo.agent_meta || {})[String(n.node_id)] || (topo.agent_meta || {})[n.node_id] || null;
    const selected = state.selection?.type === "node" && state.selection.id === n.node_id;

    const tr = el("tr", {
      class: selected ? "selected" : "",
      onClick: () => select({ type: "node", id: n.node_id }),
    });
    tr.appendChild(el("td", { class: "mono", text: String(n.node_id) }));
    tr.appendChild(el("td", { class: "mono", text: n.name }));
    tr.appendChild(el("td", null, pill(t(`role.${n.role}`), n.role === "relay" ? "purple" : "accent")));

    const stCell = el("td");
    stCell.appendChild(pill(t(online ? "pill.online" : "pill.offline"), online ? "ok" : "bad"));
    if (n.standby) stCell.appendChild(pill(t("pill.standby"), "dim"));
    if (n.drain) stCell.appendChild(pill(t(autoDrained ? "pill.autoDrain" : "pill.drain"), "warn"));
    if (suspect) stCell.appendChild(pill(t("pill.suspect"), "bad"));
    tr.appendChild(stCell);

    tr.appendChild(el("td", { class: "mono muted", text: meta?.version || "—" }));
    tr.appendChild(el("td", { class: "mono muted", text: [n.endpoint, n.endpoint_v6].filter(Boolean).join(" / ") || "—" }));
    tr.appendChild(el("td", { class: "mono muted", text: (n.prefixes || []).join(", ") || "—" }));
    const standby = isStandbyController();
    const actBtn = el("button", {
      type: "button",
      class: `btn btn-sm ${n.drain ? "btn-ok" : "btn-warn"}`,
      text: n.drain ? t("btn.undrain") : t("btn.drain"),
      title: standby ? standbyDrainTooltip() : "",
      onClick: (ev) => {
        ev.stopPropagation();
        openDrainModal(n, !n.drain);
      },
    });
    if (standby) actBtn.disabled = true;
    tr.appendChild(el("td", null, actBtn));
    tbody.appendChild(tr);
  }
  table.appendChild(tbody);
  dom.tabContent.appendChild(table);
}

function renderEventsTable() {
  const q = state.filterText.trim().toLowerCase();
  const cat = state.eventFilter;
  const rows = state.events.filter((ev) => {
    const cls = classifyEvent(ev.reason);
    if (cat !== "all" && cls !== cat) return false;
    if (!q) return true;
    const text = `${ev.reason} ${nodeName(state.nodeMap, ev.src_node)} ${nodeName(state.nodeMap, ev.dst_node)}`.toLowerCase();
    return text.includes(q);
  });

  if (!rows.length) {
    dom.tabContent.appendChild(el("div", { class: "empty-state", text: t("empty.events") }));
    return;
  }

  const table = el("table", { class: "data-table" });
  table.appendChild(el("thead", null, el("tr", null,
    el("th", { text: t("th.time") }),
    el("th", { text: t("th.scope") }),
    el("th", { text: t("th.transition") }),
    el("th", { text: t("th.reason") }),
  )));
  const tbody = el("tbody");
  for (const ev of rows) {
    const cls = classifyEvent(ev.reason);
    const scope = ev.dst_node
      ? `${nodeName(state.nodeMap, ev.src_node)} ↔ ${nodeName(state.nodeMap, ev.dst_node)}`
      : nodeName(state.nodeMap, ev.src_node);
    const trans = ev.old_path || ev.new_path
      ? `${ev.old_path ? formatHopChain(state.nodeMap, ev.src_node, ev.old_path) : "∅"} → ${ev.new_path ? formatHopChain(state.nodeMap, ev.src_node, ev.new_path) : "∅"}`
      : "—";
    const tr = el("tr", { class: `event-row-${cls}` });
    tr.appendChild(el("td", { class: "mono", title: ev.timestamp, text: `${formatClock(ev.timestamp)} `, }, el("span", { class: "dim", text: formatAgo(ev.timestamp) })));
    tr.appendChild(el("td", { class: "mono", text: scope }));
    tr.appendChild(el("td", { class: "path-chip muted", text: trans }));
    tr.appendChild(el("td", { text: ev.reason }));
    tbody.appendChild(tr);
  }
  table.appendChild(tbody);
  dom.tabContent.appendChild(table);
}

// Event bindings
dom.pollSelect.addEventListener("change", () => {
  state.pollMs = Number(dom.pollSelect.value);
  schedulePoll();
});
dom.btnRefresh.addEventListener("click", () => fetchAll());
dom.btnLang.addEventListener("click", () => {
  toggleLang();
  applyStaticI18n();
  syncThemeButton();
  syncLangButton();
  if (state.topology) {
    setLiveStatus("ok", t("live.ok", { time: formatClock(Date.now() / 1000) }));
    renderAll();
  }
});
dom.btnTheme.addEventListener("click", () => {
  const next = document.documentElement.getAttribute("data-theme") === "dark" ? "light" : "dark";
  document.documentElement.setAttribute("data-theme", next);
  try { window.localStorage.setItem("quiver_theme", next); } catch {}
  syncThemeButton();
});
dom.btnLogout.addEventListener("click", () => {
  clearToken();
  dom.btnLogout.classList.add("hidden");
  fetchAll();
});
dom.pathSelect.addEventListener("change", () => {
  const val = dom.pathSelect.value;
  select(val ? { type: "path", key: val } : null);
});
dom.btnResetView.addEventListener("click", () => select(null));
dom.btnClearSel.addEventListener("click", () => select(null));

for (const tab of dom.tabs) {
  tab.addEventListener("click", () => {
    state.activeTab = tab.dataset.tab;
    state.sortCol = "";
    for (const t of dom.tabs) t.classList.toggle("active", t === tab);
    renderActiveTab();
  });
}
dom.tableFilter.addEventListener("input", () => {
  state.filterText = dom.tableFilter.value;
  renderActiveTab();
});
dom.eventFilter.addEventListener("change", () => {
  state.eventFilter = dom.eventFilter.value;
  renderActiveTab();
});

dom.authForm.addEventListener("submit", async (ev) => {
  ev.preventDefault();
  const tok = dom.authInput.value.trim();
  if (!tok) return;
  dom.authError.classList.add("hidden");
  setToken(tok);
  try {
    await getTopology();
    dom.authInput.value = "";
    dom.authModal.classList.add("hidden");
    dom.btnLogout.classList.remove("hidden");
    await fetchAll();
  } catch (err) {
    clearToken();
    dom.authError.textContent = err instanceof AuthRequiredError ? t("auth.invalid") : err.message;
    dom.authError.classList.remove("hidden");
  }
});

dom.drainCancel.addEventListener("click", () => {
  dom.drainModal.classList.add("hidden");
  state.pendingDrain = null;
});
dom.drainForm.addEventListener("submit", async (ev) => {
  ev.preventDefault();
  if (!state.pendingDrain) return;
  const { node, drain } = state.pendingDrain;
  dom.drainError.classList.add("hidden");
  try {
    await postDrain(node.node_id, drain, dom.drainReason.value.trim());
    dom.drainModal.classList.add("hidden");
    state.pendingDrain = null;
    await fetchAll();
  } catch (err) {
    dom.drainError.textContent = err.message;
    dom.drainError.classList.remove("hidden");
  }
});

document.addEventListener("keydown", (ev) => {
  if (ev.key === "Escape") {
    if (!dom.drainModal.classList.contains("hidden")) {
      dom.drainModal.classList.add("hidden");
      state.pendingDrain = null;
    } else if (state.selection) {
      select(null);
    }
  }
});

initLang();
applyStaticI18n();
syncLangButton();
initTheme();
fetchAll();
schedulePoll();
