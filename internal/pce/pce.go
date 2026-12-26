// Package pce implements Quiver's centralized Path Computation Engine with
// role-based transit constraints, symmetric paths, node-disjoint backups, and anti-flapping.
package pce

import (
	"cmp"
	"fmt"
	"maps"
	"math"
	"slices"
	"sync"
	"time"

	"github.com/soasurs/quiver/internal/control"
)

const MaxEvents = 200

// Policy tunes edge scoring, hard pruning, and anti-flapping hysteresis.
type Policy struct {
	LossWeight      float64       `json:"loss_weight"`
	MaxLossPct      float64       `json:"max_loss_pct"`
	LoadWeight      float64       `json:"load_weight"`
	HysteresisRatio float64       `json:"hysteresis_ratio"`
	DegradeConfirm  time.Duration `json:"degrade_confirm"`
	HoldDown        time.Duration `json:"hold_down"`
}

// DefaultPolicy returns sensible production defaults.
func DefaultPolicy() Policy {
	return Policy{
		LossWeight:      50.0,
		MaxLossPct:      10.0,
		LoadWeight:      20.0,
		HysteresisRatio: 0.30,
		DegradeConfirm:  30 * time.Second,
		HoldDown:        60 * time.Second,
	}
}

// NodeSpec describes a node's static policy and live operational flags.
type NodeSpec struct {
	NodeID        uint8        `json:"node_id"`
	Name          string       `json:"name"`
	Role          control.Role `json:"role"`
	Endpoint      string       `json:"endpoint,omitempty"`
	Prefixes      []string     `json:"prefixes,omitempty"`
	QuotaPenalty  float64      `json:"quota_penalty,omitzero"`
	MaxTransitBps uint64       `json:"max_transit_bps,omitzero"`
	NoTransit     bool         `json:"no_transit,omitzero"`
	Standby       bool         `json:"standby,omitzero"`
	Drain         bool         `json:"drain,omitzero"`
}

// RouteEvent records a path transition with a human-readable reason.
type RouteEvent struct {
	Timestamp time.Time `json:"timestamp"`
	SrcNode   uint8     `json:"src_node"`
	DstNode   uint8     `json:"dst_node"`
	OldPath   []uint8   `json:"old_path,omitempty"`
	NewPath   []uint8   `json:"new_path,omitempty"`
	Reason    string    `json:"reason"`
}

// ActivePath captures the PCE's currently selected canonical path for a node pair.
type ActivePath struct {
	SrcNode uint8   `json:"src_node"`
	DstNode uint8   `json:"dst_node"`
	Primary []uint8 `json:"primary,omitempty"`
	Backup  []uint8 `json:"backup,omitempty"`
	Cost    float64 `json:"cost"`
}

// LinkSpec defines an allowed underlay adjacency with an explicit dial direction.
// If Endpoint is empty, the dialer uses the listener node's default Endpoint.
type LinkSpec struct {
	Dialer   uint8  `json:"dialer"`
	Listener uint8  `json:"listener"`
	Endpoint string `json:"endpoint,omitempty"`
}

type edgeKey struct {
	from, to uint8
}

type pairKey struct {
	a, b uint8 // always a < b
}

type pairState struct {
	primary       []uint8
	backup        []uint8
	switchedAt    time.Time
	degradeSince  time.Time
	degradeTarget []uint8
}

// Engine holds the global network graph and computes symmetric primary/backup paths.
type Engine struct {
	mu      sync.Mutex
	policy  Policy
	nodes   map[uint8]*NodeSpec
	allowed map[pairKey]LinkSpec
	links   map[edgeKey]control.LinkMetrics
	pairs   map[pairKey]*pairState
	events  []RouteEvent
}

// NewEngine creates a PCE engine with the supplied policy (zero fields filled with defaults).
func NewEngine(policy Policy) *Engine {
	def := DefaultPolicy()
	if policy.LossWeight <= 0 {
		policy.LossWeight = def.LossWeight
	}
	if policy.MaxLossPct <= 0 {
		policy.MaxLossPct = def.MaxLossPct
	}
	if policy.LoadWeight <= 0 {
		policy.LoadWeight = def.LoadWeight
	}
	if policy.HysteresisRatio <= 0 {
		policy.HysteresisRatio = def.HysteresisRatio
	}
	if policy.DegradeConfirm <= 0 {
		policy.DegradeConfirm = def.DegradeConfirm
	}
	if policy.HoldDown <= 0 {
		policy.HoldDown = def.HoldDown
	}
	return &Engine{
		policy:  policy,
		nodes:   make(map[uint8]*NodeSpec),
		allowed: make(map[pairKey]LinkSpec),
		links:   make(map[edgeKey]control.LinkMetrics),
		pairs:   make(map[pairKey]*pairState),
	}
}

func makePair(u, v uint8) pairKey {
	if u < v {
		return pairKey{u, v}
	}
	return pairKey{v, u}
}

// UpsertNode adds or updates a node specification (preserving dynamic Drain if not overwritten).
func (e *Engine) UpsertNode(spec NodeSpec) {
	e.mu.Lock()
	defer e.mu.Unlock()
	cp := spec
	cp.Prefixes = slices.Clone(spec.Prefixes)
	e.nodes[spec.NodeID] = &cp
}

// UpdateNodeRuntime updates dynamic registration fields (endpoint, prefixes, role, name) while preserving policy fields.
func (e *Engine) UpdateNodeRuntime(nodeID uint8, name string, role control.Role, endpoint string, prefixes []string) {
	e.mu.Lock()
	defer e.mu.Unlock()
	n, ok := e.nodes[nodeID]
	if !ok {
		e.nodes[nodeID] = &NodeSpec{
			NodeID:   nodeID,
			Name:     name,
			Role:     role,
			Endpoint: endpoint,
			Prefixes: slices.Clone(prefixes),
		}
		return
	}
	if name != "" {
		n.Name = name
	}
	if role != "" {
		n.Role = role
	}
	if endpoint != "" {
		n.Endpoint = endpoint
	}
	if len(prefixes) > 0 {
		n.Prefixes = slices.Clone(prefixes)
	}
}

// SetAllowedLinks replaces the permitted underlay peer adjacencies and their dial directions.
func (e *Engine) SetAllowedLinks(links []LinkSpec) {
	e.mu.Lock()
	defer e.mu.Unlock()
	clear(e.allowed)
	for _, l := range links {
		if l.Dialer != 0 && l.Listener != 0 && l.Dialer != l.Listener {
			e.allowed[makePair(l.Dialer, l.Listener)] = l
		}
	}
}

// SetDrain marks a node drained or active for graceful maintenance.
func (e *Engine) SetDrain(nodeID uint8, drain bool, reason string, now time.Time) bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	n, ok := e.nodes[nodeID]
	if !ok {
		return false
	}
	if n.Drain == drain {
		return true
	}
	n.Drain = drain
	action := "undrained"
	if drain {
		action = "drained"
	}
	msg := fmt.Sprintf("node %d (%s) %s", nodeID, n.Name, action)
	if reason != "" {
		msg += ": " + reason
	}
	e.recordEventLocked(RouteEvent{
		Timestamp: now,
		SrcNode:   nodeID,
		Reason:    msg,
	})
	return true
}

// UpdateLinkReport stores the latest metrics reported by fromNode.
// Returns changedUp=true if any link's Up/Down state flipped.
func (e *Engine) UpdateLinkReport(fromNode uint8, metrics []control.LinkMetrics) (changedUp bool) {
	e.mu.Lock()
	defer e.mu.Unlock()
	for _, m := range metrics {
		key := edgeKey{from: fromNode, to: m.PeerID}
		prev, exists := e.links[key]
		if !exists || prev.Up != m.Up {
			changedUp = true
		}
		e.links[key] = m
	}
	return changedUp
}

// PeersFor returns the PeerInfo list for nodeID based on explicit LinkSpec dial directions.
func (e *Engine) PeersFor(nodeID uint8) []control.PeerInfo {
	e.mu.Lock()
	defer e.mu.Unlock()
	if _, ok := e.nodes[nodeID]; !ok {
		return nil
	}
	var peers []control.PeerInfo
	for _, ls := range e.allowed {
		switch nodeID {
		case ls.Dialer:
			listener, ok := e.nodes[ls.Listener]
			if !ok {
				continue
			}
			ep := cmp.Or(ls.Endpoint, listener.Endpoint)
			peers = append(peers, control.PeerInfo{
				NodeID:   listener.NodeID,
				Name:     listener.Name,
				Role:     listener.Role,
				Endpoint: ep,
				Dial:     ep != "",
			})
		case ls.Listener:
			dialer, ok := e.nodes[ls.Dialer]
			if !ok {
				continue
			}
			peers = append(peers, control.PeerInfo{
				NodeID: dialer.NodeID,
				Name:   dialer.Name,
				Role:   dialer.Role,
				Dial:   false,
			})
		}
	}
	slices.SortFunc(peers, func(a, b control.PeerInfo) int {
		if a.NodeID < b.NodeID {
			return -1
		}
		if a.NodeID > b.NodeID {
			return 1
		}
		return 0
	})
	return peers
}

// SnapshotNodes returns copies of all known nodes sorted by NodeID.
func (e *Engine) SnapshotNodes() []NodeSpec {
	e.mu.Lock()
	defer e.mu.Unlock()
	out := make([]NodeSpec, 0, len(e.nodes))
	for _, n := range e.nodes {
		cp := *n
		cp.Prefixes = slices.Clone(n.Prefixes)
		out = append(out, cp)
	}
	slices.SortFunc(out, func(a, b NodeSpec) int {
		if a.NodeID < b.NodeID {
			return -1
		}
		if a.NodeID > b.NodeID {
			return 1
		}
		return 0
	})
	return out
}

// SnapshotLinks returns all latest directed link reports.
func (e *Engine) SnapshotLinks() []control.LinkReport {
	e.mu.Lock()
	defer e.mu.Unlock()
	grouped := make(map[uint8][]control.LinkMetrics)
	for k, m := range e.links {
		grouped[k.from] = append(grouped[k.from], m)
	}
	ids := slices.Sorted(maps.Keys(grouped))
	out := make([]control.LinkReport, 0, len(ids))
	for _, id := range ids {
		ls := grouped[id]
		slices.SortFunc(ls, func(a, b control.LinkMetrics) int {
			if a.PeerID < b.PeerID {
				return -1
			}
			if a.PeerID > b.PeerID {
				return 1
			}
			return 0
		})
		out = append(out, control.LinkReport{NodeID: id, Links: ls})
	}
	return out
}

// SnapshotEvents returns recent route switch events (newest first).
func (e *Engine) SnapshotEvents() []RouteEvent {
	e.mu.Lock()
	defer e.mu.Unlock()
	out := slices.Clone(e.events)
	slices.Reverse(out)
	return out
}

// SnapshotPaths returns all currently active canonical paths.
func (e *Engine) SnapshotPaths() []ActivePath {
	e.mu.Lock()
	defer e.mu.Unlock()
	out := make([]ActivePath, 0, len(e.pairs))
	for pk, st := range e.pairs {
		if len(st.primary) == 0 {
			continue
		}
		cost, _ := e.evalPathLocked(pk.a, pk.b, st.primary, false, true)
		out = append(out, ActivePath{
			SrcNode: pk.a,
			DstNode: pk.b,
			Primary: slices.Clone(st.primary),
			Backup:  slices.Clone(st.backup),
			Cost:    math.Round(cost*100) / 100,
		})
	}
	slices.SortFunc(out, func(a, b ActivePath) int {
		if a.SrcNode != b.SrcNode {
			if a.SrcNode < b.SrcNode {
				return -1
			}
			return 1
		}
		if a.DstNode < b.DstNode {
			return -1
		}
		if a.DstNode > b.DstNode {
			return 1
		}
		return 0
	})
	return out
}

func (e *Engine) recordEventLocked(ev RouteEvent) {
	ev.OldPath = slices.Clone(ev.OldPath)
	ev.NewPath = slices.Clone(ev.NewPath)
	e.events = append(e.events, ev)
	if len(e.events) > MaxEvents {
		e.events = e.events[len(e.events)-MaxEvents:]
	}
}

// linkStatsLocked returns merged bidirectional link state between u and v using OR-logic for failures.
func (e *Engine) linkStatsLocked(u, v uint8, enforceMaxLoss bool) (rtt, loss float64, loadUtil float64, ok bool) {
	if len(e.allowed) > 0 {
		if _, exists := e.allowed[makePair(u, v)]; !exists {
			return 0, 0, 0, false
		}
	}
	uv, hasUV := e.links[edgeKey{u, v}]
	vu, hasVU := e.links[edgeKey{v, u}]
	if !hasUV && !hasVU {
		return 0, 0, 0, false
	}
	if (hasUV && !uv.Up) || (hasVU && !vu.Up) {
		return 0, 0, 0, false
	}
	if hasUV {
		rtt = max(rtt, uv.RTTP50Ms)
		loss = max(loss, uv.LossPct)
	}
	if hasVU {
		rtt = max(rtt, vu.RTTP50Ms)
		loss = max(loss, vu.LossPct)
	}
	if enforceMaxLoss && loss > e.policy.MaxLossPct {
		return rtt, loss, 0, false
	}
	var peakBps uint64
	if hasUV {
		peakBps = max(peakBps, uv.TxBps, uv.RxBps)
	}
	if hasVU {
		peakBps = max(peakBps, vu.TxBps, vu.RxBps)
	}
	var capBps uint64
	if nu := e.nodes[u]; nu != nil && nu.MaxTransitBps > 0 {
		capBps = nu.MaxTransitBps
	}
	if nv := e.nodes[v]; nv != nil && nv.MaxTransitBps > 0 {
		if capBps == 0 || nv.MaxTransitBps < capBps {
			capBps = nv.MaxTransitBps
		}
	}
	if capBps > 0 && peakBps > 0 {
		loadUtil = min(1.0, float64(peakBps)/float64(capBps))
	}
	return rtt, loss, loadUtil, true
}

func (e *Engine) transitAllowedLocked(src, dst, mid *NodeSpec, allowRelayForDomestic, allowStandby bool) bool {
	if mid == nil || mid.NoTransit || mid.Drain {
		return false
	}
	if mid.Standby && !allowStandby {
		return false
	}
	if src.Role == control.RoleOversea && dst.Role == control.RoleOversea {
		return mid.Role == control.RoleOversea
	}
	if src.Role == control.RoleDomestic && dst.Role == control.RoleDomestic {
		if allowRelayForDomestic {
			return mid.Role == control.RoleDomestic || mid.Role == control.RoleRelay
		}
		return mid.Role == control.RoleDomestic
	}
	return true
}

func (e *Engine) pathUsesStandbyLocked(path []uint8) bool {
	if len(path) <= 1 {
		return false
	}
	for _, hop := range path[:len(path)-1] {
		if n := e.nodes[hop]; n != nil && n.Standby {
			return true
		}
	}
	return false
}

func (e *Engine) edgeCostLocked(u, v, dst uint8, enforceMaxLoss bool) (float64, bool) {
	rtt, loss, loadUtil, ok := e.linkStatsLocked(u, v, enforceMaxLoss)
	if !ok {
		return 0, false
	}
	cost := rtt + e.policy.LossWeight*loss + e.policy.LoadWeight*loadUtil
	if v != dst {
		if nv := e.nodes[v]; nv != nil {
			cost += nv.QuotaPenalty
		}
	}
	if cost < 0.01 {
		cost = 0.01
	}
	return cost, true
}

func (e *Engine) evalPathLocked(srcID, dstID uint8, path []uint8, enforceMaxLoss, allowStandby bool) (float64, bool) {
	if len(path) == 0 || path[len(path)-1] != dstID {
		return 0, false
	}
	src := e.nodes[srcID]
	dst := e.nodes[dstID]
	if src == nil || dst == nil {
		return 0, false
	}
	total := 0.0
	cur := srcID
	for i, hop := range path {
		if i < len(path)-1 {
			if !e.transitAllowedLocked(src, dst, e.nodes[hop], true, allowStandby) {
				return 0, false
			}
		}
		c, ok := e.edgeCostLocked(cur, hop, dstID, enforceMaxLoss)
		if !ok {
			return 0, false
		}
		total += c
		cur = hop
	}
	return total, true
}

func (e *Engine) computeBestPathLocked(a, b uint8, excluded map[uint8]bool, allowRelayOnFirstPass bool) (path []uint8, cost float64, usedStandby bool, relaxedLoss bool, ok bool) {
	// Tier 1: non-standby, enforce MaxLossPct.
	path, cost, ok = e.dijkstraLocked(a, b, excluded, allowRelayOnFirstPass, false, true)
	if !ok && !allowRelayOnFirstPass {
		path, cost, ok = e.dijkstraLocked(a, b, excluded, true, false, true)
	}
	if ok {
		return path, cost, e.pathUsesStandbyLocked(path), false, true
	}

	// Tier 2: non-standby, relax MaxLossPct so transient loss never spills onto standby nodes.
	path, cost, ok = e.dijkstraLocked(a, b, excluded, allowRelayOnFirstPass, false, false)
	if !ok && !allowRelayOnFirstPass {
		path, cost, ok = e.dijkstraLocked(a, b, excluded, true, false, false)
	}
	if ok {
		return path, cost, e.pathUsesStandbyLocked(path), true, true
	}

	// Tier 3: allow standby, enforce MaxLossPct.
	path, cost, ok = e.dijkstraLocked(a, b, excluded, true, true, true)
	if ok {
		return path, cost, e.pathUsesStandbyLocked(path), false, true
	}

	// Tier 4: last resort, allow standby and relax MaxLossPct.
	path, cost, ok = e.dijkstraLocked(a, b, excluded, true, true, false)
	if ok {
		return path, cost, e.pathUsesStandbyLocked(path), true, true
	}
	return nil, 0, false, false, false
}

func (e *Engine) dijkstraLocked(srcID, dstID uint8, excluded map[uint8]bool, allowRelayForDomestic, allowStandby, enforceMaxLoss bool) (path []uint8, cost float64, ok bool) {
	src := e.nodes[srcID]
	dst := e.nodes[dstID]
	if src == nil || dst == nil || srcID == dstID {
		return nil, 0, false
	}
	dist := map[uint8]float64{srcID: 0}
	prev := make(map[uint8]uint8)
	visited := make(map[uint8]bool)

	for {
		var u uint8
		best := math.Inf(1)
		found := false
		for id, d := range dist {
			if visited[id] {
				continue
			}
			if d < best {
				best = d
				u = id
				found = true
			}
		}
		if !found {
			return nil, 0, false
		}
		if u == dstID {
			break
		}
		visited[u] = true

		for vID, vNode := range e.nodes {
			if visited[vID] || vID == u {
				continue
			}
			if vID != dstID {
				if excluded[vID] || !e.transitAllowedLocked(src, dst, vNode, allowRelayForDomestic, allowStandby) {
					continue
				}
			}
			ec, edgeOK := e.edgeCostLocked(u, vID, dstID, enforceMaxLoss)
			if !edgeOK {
				continue
			}
			nd := best + ec
			if cur, seen := dist[vID]; !seen || nd < cur {
				dist[vID] = nd
				prev[vID] = u
			}
		}
	}

	var rev []uint8
	for cur := dstID; cur != srcID; cur = prev[cur] {
		rev = append(rev, cur)
	}
	slices.Reverse(rev)
	return rev, dist[dstID], true
}

func reversePath(srcID uint8, forward []uint8) []uint8 {
	// forward is [hop1, hop2, ..., dst]; reverse from dst back to src is [..., hop2, hop1, src].
	if len(forward) == 0 {
		return nil
	}
	rev := make([]uint8, 0, len(forward))
	for i := len(forward) - 2; i >= 0; i-- {
		rev = append(rev, forward[i])
	}
	rev = append(rev, srcID)
	return rev
}

// ComputeAll recalculates symmetric primary/backup paths for all edge node pairs with prefixes.
// Returns per-node FIB entries keyed by NodeID plus any newly emitted RouteEvents.
func (e *Engine) ComputeAll(now time.Time) (map[uint8][]control.FibEntry, []RouteEvent) {
	e.mu.Lock()
	defer e.mu.Unlock()

	var edgeIDs []uint8
	for id, n := range e.nodes {
		if len(n.Prefixes) > 0 {
			edgeIDs = append(edgeIDs, id)
		}
	}
	slices.Sort(edgeIDs)

	fibs := make(map[uint8][]control.FibEntry, len(edgeIDs))
	for _, id := range edgeIDs {
		fibs[id] = nil
	}
	var newEvents []RouteEvent

	for i := range len(edgeIDs) {
		for j := i + 1; j < len(edgeIDs); j++ {
			a, b := edgeIDs[i], edgeIDs[j]
			pk := pairKey{a, b}

			cand, candCost, candStandby, candRelaxedLoss, ok := e.computeBestPathLocked(a, b, nil, false)

			st := e.pairs[pk]
			if st == nil {
				st = &pairState{}
				e.pairs[pk] = st
			}

			oldPrimary := slices.Clone(st.primary)
			selected := st.primary
			var switchReason string

			switch {
			case !ok:
				if len(st.primary) > 0 {
					selected = nil
					switchReason = "all paths unreachable"
				}
			case len(st.primary) == 0:
				selected = cand
				switchReason = fmt.Sprintf("initial path (cost=%.1f)", candCost)
			default:
				curUsesStandby := e.pathUsesStandbyLocked(st.primary)
				curCost, curOK := e.evalPathLocked(a, b, st.primary, !candRelaxedLoss, curUsesStandby)
				if !curOK {
					selected = cand
					switchReason = fmt.Sprintf("primary path failed, switched (cost=%.1f)", candCost)
				} else if slices.Equal(cand, st.primary) {
					st.degradeSince = time.Time{}
					st.degradeTarget = nil
				} else if !st.switchedAt.IsZero() && now.Sub(st.switchedAt) < e.policy.HoldDown {
					// Hold-down active: suppress non-failure flap.
				} else {
					better := (curUsesStandby && !candStandby) ||
						(curUsesStandby == candStandby && candCost <= curCost*(1.0-e.policy.HysteresisRatio))
					if better {
						if !slices.Equal(st.degradeTarget, cand) {
							st.degradeSince = now
							st.degradeTarget = slices.Clone(cand)
						} else if now.Sub(st.degradeSince) >= e.policy.DegradeConfirm {
							selected = cand
							if curUsesStandby && !candStandby {
								switchReason = fmt.Sprintf("primary relay recovered from standby (%.1f -> %.1f)", curCost, candCost)
							} else {
								switchReason = fmt.Sprintf("better path confirmed (%.1f -> %.1f)", curCost, candCost)
							}
						}
					} else {
						st.degradeSince = time.Time{}
						st.degradeTarget = nil
					}
				}
			}

			if switchReason != "" {
				st.primary = slices.Clone(selected)
				st.switchedAt = now
				st.degradeSince = time.Time{}
				st.degradeTarget = nil
				ev := RouteEvent{
					Timestamp: now,
					SrcNode:   a,
					DstNode:   b,
					OldPath:   oldPrimary,
					NewPath:   slices.Clone(selected),
					Reason:    switchReason,
				}
				e.recordEventLocked(ev)
				newEvents = append(newEvents, ev)
			}

			// Compute node-disjoint backup path against current primary intermediates.
			var backup []uint8
			if len(st.primary) > 0 {
				excluded := make(map[uint8]bool)
				for _, hop := range st.primary[:len(st.primary)-1] {
					excluded[hop] = true
				}
				if len(excluded) > 0 {
					var bok bool
					backup, _, _, _, bok = e.computeBestPathLocked(a, b, excluded, true)
					if !bok && len(excluded) > 1 {
						// Fall back to excluding only the first hop.
						firstOnly := map[uint8]bool{st.primary[0]: true}
						backup, _, _, _, _ = e.computeBestPathLocked(a, b, firstOnly, true)
					}
				}
			}
			st.backup = slices.Clone(backup)

			if len(st.primary) == 0 {
				continue
			}
			revPrimary := reversePath(a, st.primary)
			revBackup := reversePath(a, st.backup)

			nodeA := e.nodes[a]
			nodeB := e.nodes[b]
			for _, pfx := range nodeB.Prefixes {
				fibs[a] = append(fibs[a], control.FibEntry{
					Prefix:      pfx,
					DstNodeID:   b,
					PrimaryPath: slices.Clone(st.primary),
					BackupPath:  slices.Clone(st.backup),
				})
			}
			for _, pfx := range nodeA.Prefixes {
				fibs[b] = append(fibs[b], control.FibEntry{
					Prefix:      pfx,
					DstNodeID:   a,
					PrimaryPath: slices.Clone(revPrimary),
					BackupPath:  slices.Clone(revBackup),
				})
			}
		}
	}

	// Deterministic ordering of FIB entries per node.
	for id := range fibs {
		slices.SortFunc(fibs[id], func(x, y control.FibEntry) int {
			if x.Prefix < y.Prefix {
				return -1
			}
			if x.Prefix > y.Prefix {
				return 1
			}
			return 0
		})
	}
	return fibs, newEvents
}
