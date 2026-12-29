const LANG_KEY = "quiver_lang";

const DICT = {
  en: {
    "page.title": "Quiver SDN Dashboard",
    "brand.sub": "SDN Control Plane",
    "brand.connecting": "connecting…",
    "brand.meta": "ctrl {ver}{commit} · uptime {uptime}",

    "live.idle": "Idle",
    "live.ok": "Live · {time}",
    "live.auth": "Auth required",
    "live.err": "Error",
    "live.paused": "Paused",

    "btn.refresh": "Refresh",
    "btn.refreshTitle": "Refresh now",
    "btn.themeLight": "Light",
    "btn.themeDark": "Dark",
    "btn.themeTitle": "Toggle theme",
    "btn.langTitle": "Switch language",
    "btn.signOut": "Sign Out",
    "btn.signOutTitle": "Clear session token",
    "btn.reset": "Reset",
    "btn.overview": "Overview",
    "btn.drain": "Drain",
    "btn.undrain": "Undrain",
    "btn.drainNode": "Drain Node",
    "btn.undrainNode": "Undrain Node",
    "btn.connect": "Connect",
    "btn.cancel": "Cancel",

    "kpi.nodes": "Nodes Online",
    "kpi.allHealthy": "All nodes healthy",
    "kpi.drainedCount": "{n} drained",
    "kpi.suspectCount": "{n} suspect",
    "kpi.offlineCount": "{n} offline",
    "kpi.links": "Active Links",
    "kpi.linksSub": "v4: {v4} up · v6: {v6} up",
    "kpi.fib": "FIB Convergence",
    "kpi.fibEpoch": "Epoch {epoch}",
    "kpi.fibTip": "{converged} / {total} edges converged · Epoch {epoch}",
    "kpi.bw": "Cluster Throughput",
    "kpi.bwSub": "Tx {tx} · Rx {rx}",
    "kpi.bwInit": "Tx + Rx aggregate",

    "topo.title": "Topology & SR-TE Paths",
    "topo.selectPath": "Highlight path…",
    "topo.noData": "No topology data yet",
    "topo.legPrimary": "Primary path",
    "topo.legBackup": "Backup (FRR)",
    "topo.legOk": "Healthy",
    "topo.legWarn": "Degraded",
    "topo.legDown": "Down",
    "topo.legStandby": "Standby relay",
    "role.domestic": "domestic",
    "role.relay": "relay",
    "role.oversea": "oversea",
    "badge.suspect": "SUSPECT",
    "badge.autoDrain": "AUTO-DRN",
    "badge.drain": "DRAIN",
    "badge.offline": "OFFLINE",
    "badge.standby": "STANDBY",
    "badge.fibLag": "FIB LAG",

    "insp.overview": "Cluster Overview",
    "insp.nodeFallback": "Node #{id}",
    "insp.pathTitle": "Path: {a} ↔ {b}",
    "insp.pathFallback": "Path Inspector",
    "insp.clusterBw": "Cluster Throughput",
    "insp.pcePolicy": "PCE Cost & Hysteresis Policy",
    "insp.weights": "Weights (Tail/Jit/Loss/Load)",
    "insp.maxLoss": "Max Loss Prune",
    "insp.hysteresis": "Hysteresis Ratio",
    "insp.holdConfirm": "HoldDown / Confirm",
    "insp.srtePolicies": "SR-TE Path Policies ({n})",
    "insp.noPolicies": "No custom via/avoid policies configured.",
    "insp.agentVer": "Agent Version",
    "insp.sessionUptime": "Session Uptime",
    "insp.epV4": "IPv4 Endpoint",
    "insp.epV6": "IPv6 Endpoint",
    "insp.ackEpoch": "FIB Ack Epoch",
    "insp.capQuota": "Max Transit / Quota",
    "insp.prefixes": "Advertised Prefixes",
    "insp.routes": "Routes ({n})",
    "insp.costVal": "cost {cost}",
    "insp.directions": "Directions",
    "insp.primaryCost": "Primary Cost (PCE)",
    "insp.hops": "Hops",
    "insp.primaryPath": "Primary Path",
    "insp.backupPath": "Backup Path (Local FRR)",
    "insp.noBackup": "None (no node-disjoint backup)",
    "insp.matchedPolicy": "Matched Policy",
    "insp.hopBreakdown": "Hop Cost Breakdown",

    "chart.rtt": "RTT",
    "chart.bw": "Throughput",
    "chart.loss": "Loss/Jit",
    "chart.loading": "Loading history…",
    "chart.empty": "Collecting samples (every 5s)…",
    "chart.lossPct": "Loss%",
    "chart.jitter": "Jitter",

    "tab.paths": "Paths & Policies",
    "tab.links": "Underlay Links",
    "tab.nodes": "Nodes",
    "tab.events": "Events",
    "filter.placeholder": "Filter…",
    "evFilter.all": "All events",
    "evFilter.fail": "Failures / Suspect",
    "evFilter.drain": "Drain / Undrain",
    "evFilter.recover": "Recovery / Family",

    "th.pair": "Pair",
    "th.primary": "Primary Path",
    "th.backup": "Backup Path (FRR)",
    "th.policy": "Policy",
    "th.cost": "Cost",
    "th.dirLink": "Directed Link",
    "th.fam": "Fam",
    "th.status": "Status",
    "th.p50": "P50",
    "th.p95": "P95",
    "th.jitter": "Jitter",
    "th.loss": "Loss",
    "th.tx": "Tx",
    "th.rx": "Rx",
    "th.id": "ID",
    "th.name": "Name",
    "th.role": "Role",
    "th.state": "State",
    "th.version": "Version",
    "th.endpoints": "Endpoints",
    "th.prefixes": "Prefixes",
    "th.action": "Action",
    "th.time": "Time",
    "th.scope": "Scope",
    "th.transition": "Transition",
    "th.reason": "Reason",

    "empty.paths": "No paths match the filter.",
    "empty.links": "No links match the filter.",
    "empty.events": "No events match the filter.",

    "pill.online": "online",
    "pill.offline": "offline",
    "pill.up": "up",
    "pill.down": "down",
    "pill.active": "active",
    "pill.standby": "standby",
    "pill.noTransit": "no-transit",
    "pill.drain": "drain",
    "pill.autoDrain": "auto-drain",
    "pill.suspect": "suspect",

    "ago.s": "{n}s ago",
    "ago.m": "{n}m ago",
    "ago.h": "{n}h ago",
    "ago.d": "{n}d ago",

    "auth.title": "Controller Authentication",
    "auth.desc": "Enter the http_auth_token configured on quiver-ctrl. The token is kept only in this tab's sessionStorage.",
    "auth.tokenLabel": "Bearer Token",
    "auth.placeholder": "Paste http_auth_token",
    "auth.invalid": "Invalid bearer token.",

    "drain.titleOn": "Drain {name} (#{id})?",
    "drain.titleOff": "Undrain {name} (#{id})?",
    "drain.descOn": "Traffic will immediately shift away from this node onto backup/alternate paths. Manual drain persists across restarts until undrained.",
    "drain.descOff": "This node will become eligible for transit routing again (subject to HoldDown/DegradeConfirm).",
    "drain.reasonLabel": "Reason (optional)",
    "drain.reasonPlaceholder": "e.g. maintenance",
    "drain.standbyTip": "Read-only on standby controller (leader: {leader})",
    "ha.leader": "LEADER",
    "ha.standby": "STANDBY",
    "ha.badgeTip": "Controller {id} · role={role} · term={term} · leader={leader}",
    "ha.section": "HA Quorum ({role} · term {term})",
    "ha.quorumMeta": "id={id} · prio={prio} · quorum={quorum} · leader={leader}",
    "ha.healthy": "healthy",
    "ha.unreachable": "unreachable",
    "ha.self": "self",
    "ha.drift": "DRIFT",
    "ha.driftBadge": "{role} · DRIFT",
    "ha.driftBanner": "Config drift detected across HA peers ({peers}). Reload controller.json to align before failover.",
    "ha.cfgHash": "cfg={hash}",
    "ha.peerDriftTip": "Peer config hash {peer} differs from local {local}",
    "ha.peerHashTip": "Config hash: {hash}",
    "err.refresh": "Refresh failed: {msg}",
  },

  "zh-CN": {
    "page.title": "Quiver SDN 控制台",
    "brand.sub": "SDN 控制平面",
    "brand.connecting": "连接中…",
    "brand.meta": "控制器 {ver}{commit} · 运行 {uptime}",

    "live.idle": "空闲",
    "live.ok": "实时 · {time}",
    "live.auth": "需要认证",
    "live.err": "异常",
    "live.paused": "已暂停",

    "btn.refresh": "刷新",
    "btn.refreshTitle": "立即刷新",
    "btn.themeLight": "浅色",
    "btn.themeDark": "深色",
    "btn.themeTitle": "切换主题",
    "btn.langTitle": "切换语言",
    "btn.signOut": "退出",
    "btn.signOutTitle": "清除会话令牌",
    "btn.reset": "重置",
    "btn.overview": "总览",
    "btn.drain": "摘流",
    "btn.undrain": "恢复",
    "btn.drainNode": "摘流节点",
    "btn.undrainNode": "恢复节点",
    "btn.connect": "连接",
    "btn.cancel": "取消",

    "kpi.nodes": "在线节点",
    "kpi.allHealthy": "所有节点状态正常",
    "kpi.drainedCount": "{n} 摘流",
    "kpi.suspectCount": "{n} 疑似失联",
    "kpi.offlineCount": "{n} 离线",
    "kpi.links": "活跃链路",
    "kpi.linksSub": "v4: {v4} 在线 · v6: {v6} 在线",
    "kpi.fib": "FIB 收敛状态",
    "kpi.fibEpoch": "版本 {epoch}",
    "kpi.fibTip": "{converged} / {total} 个边缘节点已收敛 · 版本 {epoch}",
    "kpi.bw": "集群总吞吐",
    "kpi.bwSub": "发送 {tx} · 接收 {rx}",
    "kpi.bwInit": "发送 + 接收汇总",

    "topo.title": "拓扑与 SR-TE 路径",
    "topo.selectPath": "高亮路径…",
    "topo.noData": "暂无拓扑数据",
    "topo.legPrimary": "主路径",
    "topo.legBackup": "备路径 (FRR)",
    "topo.legOk": "健康",
    "topo.legWarn": "劣化",
    "topo.legDown": "断开",
    "topo.legStandby": "备用中继",
    "role.domestic": "国内节点",
    "role.relay": "中继节点",
    "role.oversea": "海外节点",
    "badge.suspect": "疑似失联",
    "badge.autoDrain": "自动摘流",
    "badge.drain": "已摘流",
    "badge.offline": "离线",
    "badge.standby": "备用",
    "badge.fibLag": "FIB 滞后",

    "insp.overview": "集群总览",
    "insp.nodeFallback": "节点 #{id}",
    "insp.pathTitle": "路径：{a} ↔ {b}",
    "insp.pathFallback": "路径详情",
    "insp.clusterBw": "集群吞吐趋势",
    "insp.pcePolicy": "PCE 代价与防抖策略",
    "insp.weights": "权重 (尾延迟/抖动/丢包/负载)",
    "insp.maxLoss": "最大丢包剪枝阈值",
    "insp.hysteresis": "滞回切换比例",
    "insp.holdConfirm": "保持期 / 确认期",
    "insp.srtePolicies": "SR-TE 路径策略 ({n})",
    "insp.noPolicies": "未配置自定义 via/avoid 策略。",
    "insp.agentVer": "Agent 版本",
    "insp.sessionUptime": "会话在线时长",
    "insp.epV4": "IPv4 地址",
    "insp.epV6": "IPv6 地址",
    "insp.ackEpoch": "FIB 已确认版本",
    "insp.capQuota": "最大中转带宽 / 配额罚分",
    "insp.prefixes": "通告前缀",
    "insp.routes": "相关路由 ({n})",
    "insp.costVal": "代价 {cost}",
    "insp.directions": "分方向指标",
    "insp.primaryCost": "主路径总代价 (PCE)",
    "insp.hops": "跳数",
    "insp.primaryPath": "主路径",
    "insp.backupPath": "备路径 (本地 FRR)",
    "insp.noBackup": "无（不存在节点不相交备路径）",
    "insp.matchedPolicy": "命中策略",
    "insp.hopBreakdown": "逐跳代价拆解",

    "chart.rtt": "延迟",
    "chart.bw": "吞吐",
    "chart.loss": "丢包/抖动",
    "chart.loading": "正在加载历史数据…",
    "chart.empty": "正在采集样本（每 5 秒）…",
    "chart.lossPct": "丢包率%",
    "chart.jitter": "抖动",

    "tab.paths": "路径与策略",
    "tab.links": "底层链路",
    "tab.nodes": "节点列表",
    "tab.events": "事件记录",
    "filter.placeholder": "筛选…",
    "evFilter.all": "全部事件",
    "evFilter.fail": "故障 / 疑似失联",
    "evFilter.drain": "摘流 / 恢复",
    "evFilter.recover": "恢复 / 协议族切换",

    "th.pair": "节点对",
    "th.primary": "主路径",
    "th.backup": "备路径 (FRR)",
    "th.policy": "策略",
    "th.cost": "代价",
    "th.dirLink": "有向链路",
    "th.fam": "协议族",
    "th.status": "状态",
    "th.p50": "P50",
    "th.p95": "P95",
    "th.jitter": "抖动",
    "th.loss": "丢包率",
    "th.tx": "发送",
    "th.rx": "接收",
    "th.id": "ID",
    "th.name": "名称",
    "th.role": "角色",
    "th.state": "状态",
    "th.version": "版本",
    "th.endpoints": "地址",
    "th.prefixes": "前缀",
    "th.action": "操作",
    "th.time": "时间",
    "th.scope": "范围",
    "th.transition": "路径变化",
    "th.reason": "原因",

    "empty.paths": "没有匹配筛选条件的路径。",
    "empty.links": "没有匹配筛选条件的链路。",
    "empty.events": "没有匹配筛选条件的事件。",

    "pill.online": "在线",
    "pill.offline": "离线",
    "pill.up": "正常",
    "pill.down": "断开",
    "pill.active": "当前",
    "pill.standby": "备用",
    "pill.noTransit": "禁中转",
    "pill.drain": "已摘流",
    "pill.autoDrain": "自动摘流",
    "pill.suspect": "疑似失联",

    "ago.s": "{n}秒前",
    "ago.m": "{n}分前",
    "ago.h": "{n}小时前",
    "ago.d": "{n}天前",

    "auth.title": "控制器认证",
    "auth.desc": "请输入 quiver-ctrl 配置中的 http_auth_token。令牌仅保存在当前标签页的 sessionStorage 中。",
    "auth.tokenLabel": "Bearer 令牌",
    "auth.placeholder": "粘贴 http_auth_token",
    "auth.invalid": "令牌无效。",

    "drain.titleOn": "确认摘流 {name} (#{id})？",
    "drain.titleOff": "确认恢复 {name} (#{id})？",
    "drain.descOn": "流量将立即从该节点切走至备用/替代路径。手动摘流在节点重启后仍会保持，直至人工恢复。",
    "drain.descOff": "该节点将重新参与中转选路（切回仍受保持期/确认期约束）。",
    "drain.reasonLabel": "原因（可选）",
    "drain.reasonPlaceholder": "例如：计划维护",
    "drain.standbyTip": "备控制器只读（当前主：{leader}）",
    "ha.leader": "主节点",
    "ha.standby": "备节点",
    "ha.badgeTip": "控制器 {id} · 角色={role} · 任期={term} · 主={leader}",
    "ha.section": "HA 仲裁 ({role} · 任期 {term})",
    "ha.quorumMeta": "id={id} · 优先级={prio} · 仲裁={quorum} · 主={leader}",
    "ha.healthy": "健康",
    "ha.unreachable": "失联",
    "ha.self": "本机",
    "ha.drift": "配置漂移",
    "ha.driftBadge": "{role} · 漂移",
    "ha.driftBanner": "检测到 HA 节点配置漂移（{peers}），请尽快同步并重载 controller.json 以免切主后策略不一致。",
    "ha.cfgHash": "配置={hash}",
    "ha.peerDriftTip": "对端配置哈希 {peer} 与本机 {local} 不一致",
    "ha.peerHashTip": "配置哈希：{hash}",
    "err.refresh": "刷新失败：{msg}",
  },
};

let currentLang = "en";

export function initLang() {
  let saved = "";
  try { saved = window.localStorage.getItem(LANG_KEY) || ""; } catch {}
  if (saved === "zh-CN" || saved === "en") {
    currentLang = saved;
  } else if ((navigator.language || "").toLowerCase().startsWith("zh")) {
    currentLang = "zh-CN";
  } else {
    currentLang = "en";
  }
  document.documentElement.setAttribute("lang", currentLang);
  return currentLang;
}

export function getLang() {
  return currentLang;
}

export function setLang(lang) {
  currentLang = lang === "zh-CN" ? "zh-CN" : "en";
  document.documentElement.setAttribute("lang", currentLang);
  try { window.localStorage.setItem(LANG_KEY, currentLang); } catch {}
}

export function toggleLang() {
  setLang(currentLang === "zh-CN" ? "en" : "zh-CN");
  return currentLang;
}

export function t(key, vars = null) {
  const table = DICT[currentLang] || DICT.en;
  let str = table[key] ?? DICT.en[key] ?? key;
  if (vars) {
    for (const [k, v] of Object.entries(vars)) {
      str = str.replaceAll(`{${k}}`, String(v));
    }
  }
  return str;
}

export function applyStaticI18n() {
  document.title = t("page.title");
  for (const node of document.querySelectorAll("[data-i18n]")) {
    node.textContent = t(node.dataset.i18n);
  }
  for (const node of document.querySelectorAll("[data-i18n-placeholder]")) {
    node.setAttribute("placeholder", t(node.dataset.i18nPlaceholder));
  }
  for (const node of document.querySelectorAll("[data-i18n-title]")) {
    node.setAttribute("title", t(node.dataset.i18nTitle));
  }
}
