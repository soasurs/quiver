// Package pce implements Quiver's centralized Path Computation Engine with
// role-based transit constraints, symmetric paths, node-disjoint backups, and anti-flapping.
package pce

import (
	"cmp"
	"encoding/json/v2"
	"fmt"
	"maps"
	"math"
	"slices"
	"sync"
	"time"

	"github.com/soasurs/quiver/internal/control"
	"github.com/soasurs/quiver/internal/wire"
)

const MaxEvents = 200

// Policy tunes edge scoring, hard pruning, and anti-flapping hysteresis.
type Policy struct {
	TailWeight      float64       `json:"tail_weight"`
	JitterWeight    float64       `json:"jitter_weight"`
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
		TailWeight:      0.5,
		JitterWeight:    1.0,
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
	EndpointV6    string       `json:"endpoint_v6,omitempty"`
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
// If Endpoint/EndpointV6 is empty, the dialer uses the listener node's default endpoint(s).
type LinkSpec struct {
	Dialer     uint8  `json:"dialer"`
	Listener   uint8  `json:"listener"`
	Endpoint   string `json:"endpoint,omitempty"`
	EndpointV6 string `json:"endpoint_v6,omitempty"`
}

// PathPolicyMode controls behavior when a constrained path cannot be satisfied.
type PathPolicyMode string

const (
	PathPolicyPrefer PathPolicyMode = "prefer"
	PathPolicyStrict PathPolicyMode = "strict"
)

// PathPolicy specifies symmetric per-pair Waypoint (Via) and Avoidance (Avoid) constraints.
// When normalized to the canonical pair (a < b), Via is reversed if SrcNode > DstNode.
type PathPolicy struct {
	SrcNode uint8          `json:"src_node"`
	DstNode uint8          `json:"dst_node"`
	Via     []uint8        `json:"via,omitempty"`
	Avoid   []uint8        `json:"avoid,omitempty"`
	Mode    PathPolicyMode `json:"mode,omitempty"`
}

type wirePathPolicy struct {
	SrcNode uint8          `json:"src_node"`
	DstNode uint8          `json:"dst_node"`
	Via     []int          `json:"via,omitempty"`
	Avoid   []int          `json:"avoid,omitempty"`
	Mode    PathPolicyMode `json:"mode,omitempty"`
}

func uint8sToInts(in []uint8) []int {
	if len(in) == 0 {
		return nil
	}
	out := make([]int, len(in))
	for i, v := range in {
		out[i] = int(v)
	}
	return out
}

func intsToUint8s(field string, in []int) ([]uint8, error) {
	if len(in) == 0 {
		return nil, nil
	}
	out := make([]uint8, len(in))
	for i, v := range in {
		if v < 0 || v > 255 {
			return nil, fmt.Errorf("pce: %s[%d]=%d out of uint8 range (0..255)", field, i, v)
		}
		out[i] = uint8(v)
	}
	return out, nil
}

// MarshalJSON encodes Via and Avoid as JSON integer arrays instead of base64 byte strings.
func (p PathPolicy) MarshalJSON() ([]byte, error) {
	return json.Marshal(wirePathPolicy{
		SrcNode: p.SrcNode,
		DstNode: p.DstNode,
		Via:     uint8sToInts(p.Via),
		Avoid:   uint8sToInts(p.Avoid),
		Mode:    p.Mode,
	})
}

// UnmarshalJSON decodes Via and Avoid from JSON integer arrays with uint8 range validation.
func (p *PathPolicy) UnmarshalJSON(data []byte) error {
	var w wirePathPolicy
	if err := json.Unmarshal(data, &w); err != nil {
		return err
	}
	via, err := intsToUint8s("via", w.Via)
	if err != nil {
		return err
	}
	avoid, err := intsToUint8s("avoid", w.Avoid)
	if err != nil {
		return err
	}
	*p = PathPolicy{
		SrcNode: w.SrcNode,
		DstNode: w.DstNode,
		Via:     via,
		Avoid:   avoid,
		Mode:    w.Mode,
	}
	return nil
}

type edgeKey struct {
	from, to uint8
	family   string
}

func normFamily(f string) string {
	if f == control.LinkFamilyV6 {
		return control.LinkFamilyV6
	}
	return control.LinkFamilyV4
}

type linkFamilyState struct {
	activeFamily  string
	switchedAt    time.Time
	degradeSince  time.Time
	degradeTarget string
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
	mu           sync.Mutex
	policy       Policy
	nodes        map[uint8]*NodeSpec
	allowed      map[pairKey]LinkSpec
	pathPolicies map[pairKey]PathPolicy
	links        map[edgeKey]control.LinkMetrics
	linkFamilies map[pairKey]*linkFamilyState
	pairs        map[pairKey]*pairState
	events       []RouteEvent
}

// NewEngine creates a PCE engine with the supplied policy (zero fields filled with defaults).
func NewEngine(policy Policy) *Engine {
	def := DefaultPolicy()
	if policy.TailWeight <= 0 {
		policy.TailWeight = def.TailWeight
	}
	if policy.JitterWeight <= 0 {
		policy.JitterWeight = def.JitterWeight
	}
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
		policy:       policy,
		nodes:        make(map[uint8]*NodeSpec),
		allowed:      make(map[pairKey]LinkSpec),
		pathPolicies: make(map[pairKey]PathPolicy),
		links:        make(map[edgeKey]control.LinkMetrics),
		linkFamilies: make(map[pairKey]*linkFamilyState),
		pairs:        make(map[pairKey]*pairState),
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

func validNodeID(id uint8) bool {
	return id >= 1 && id <= 254
}

// SetPathPolicies validates and atomically replaces all per-pair Waypoint/Avoid policies.
func (e *Engine) SetPathPolicies(policies []PathPolicy) error {
	next := make(map[pairKey]PathPolicy, len(policies))
	for i, p := range policies {
		if !validNodeID(p.SrcNode) || !validNodeID(p.DstNode) || p.SrcNode == p.DstNode {
			return fmt.Errorf("pce: path_policies[%d]: invalid src/dst (%d, %d)", i, p.SrcNode, p.DstNode)
		}
		mode := p.Mode
		if mode == "" {
			mode = PathPolicyPrefer
		}
		if mode != PathPolicyPrefer && mode != PathPolicyStrict {
			return fmt.Errorf("pce: path_policies[%d]: invalid mode %q", i, p.Mode)
		}
		if len(p.Via) > wire.MaxHops-1 {
			return fmt.Errorf("pce: path_policies[%d]: via exceeds max %d waypoints", i, wire.MaxHops-1)
		}
		pk := makePair(p.SrcNode, p.DstNode)
		if _, dup := next[pk]; dup {
			return fmt.Errorf("pce: path_policies[%d]: duplicate policy for pair (%d, %d)", i, pk.a, pk.b)
		}

		viaSet := make(map[uint8]bool, len(p.Via))
		for _, id := range p.Via {
			if !validNodeID(id) || id == p.SrcNode || id == p.DstNode {
				return fmt.Errorf("pce: path_policies[%d]: invalid via node %d", i, id)
			}
			if viaSet[id] {
				return fmt.Errorf("pce: path_policies[%d]: duplicate via node %d", i, id)
			}
			viaSet[id] = true
		}

		avoid := slices.Clone(p.Avoid)
		for _, id := range avoid {
			if !validNodeID(id) || id == p.SrcNode || id == p.DstNode {
				return fmt.Errorf("pce: path_policies[%d]: invalid avoid node %d", i, id)
			}
			if viaSet[id] {
				return fmt.Errorf("pce: path_policies[%d]: node %d cannot appear in both via and avoid", i, id)
			}
		}
		slices.Sort(avoid)
		avoid = slices.Compact(avoid)

		via := slices.Clone(p.Via)
		src, dst := p.SrcNode, p.DstNode
		if src > dst {
			src, dst = dst, src
			slices.Reverse(via)
		}
		next[pk] = PathPolicy{
			SrcNode: src,
			DstNode: dst,
			Via:     via,
			Avoid:   avoid,
			Mode:    mode,
		}
	}

	e.mu.Lock()
	e.pathPolicies = next
	e.mu.Unlock()
	return nil
}

// SnapshotPathPolicies returns copies of all normalized path policies sorted by (SrcNode, DstNode).
func (e *Engine) SnapshotPathPolicies() []PathPolicy {
	e.mu.Lock()
	defer e.mu.Unlock()
	out := make([]PathPolicy, 0, len(e.pathPolicies))
	for _, p := range e.pathPolicies {
		out = append(out, PathPolicy{
			SrcNode: p.SrcNode,
			DstNode: p.DstNode,
			Via:     slices.Clone(p.Via),
			Avoid:   slices.Clone(p.Avoid),
			Mode:    p.Mode,
		})
	}
	slices.SortFunc(out, func(a, b PathPolicy) int {
		if c := cmp.Compare(a.SrcNode, b.SrcNode); c != 0 {
			return c
		}
		return cmp.Compare(a.DstNode, b.DstNode)
	})
	return out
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
		m.Family = normFamily(m.Family)
		key := edgeKey{from: fromNode, to: m.PeerID, family: m.Family}
		prev, exists := e.links[key]
		if !exists || prev.Up != m.Up {
			changedUp = true
		}
		e.links[key] = m
	}
	return changedUp
}

func (e *Engine) activeFamilyLocked(pk pairKey) string {
	if st := e.linkFamilies[pk]; st != nil {
		return st.activeFamily
	}
	return ""
}

// PeersFor returns the PeerInfo list for nodeID based on explicit LinkSpec dial directions.
func (e *Engine) PeersFor(nodeID uint8) []control.PeerInfo {
	e.mu.Lock()
	defer e.mu.Unlock()
	self, ok := e.nodes[nodeID]
	if !ok {
		return nil
	}
	var peers []control.PeerInfo
	for _, ls := range e.allowed {
		pk := makePair(ls.Dialer, ls.Listener)
		activeFam := e.activeFamilyLocked(pk)
		switch nodeID {
		case ls.Dialer:
			listener, ok := e.nodes[ls.Listener]
			if !ok {
				continue
			}
			ep := cmp.Or(ls.Endpoint, listener.Endpoint)
			epV6 := ls.EndpointV6
			if epV6 == "" && self.EndpointV6 != "" && listener.EndpointV6 != "" {
				epV6 = listener.EndpointV6
			}
			peers = append(peers, control.PeerInfo{
				NodeID:       listener.NodeID,
				Name:         listener.Name,
				Role:         listener.Role,
				Endpoint:     ep,
				EndpointV6:   epV6,
				ActiveFamily: activeFam,
				Dial:         ep != "" || epV6 != "",
			})
		case ls.Listener:
			dialer, ok := e.nodes[ls.Dialer]
			if !ok {
				continue
			}
			peers = append(peers, control.PeerInfo{
				NodeID:       dialer.NodeID,
				Name:         dialer.Name,
				Role:         dialer.Role,
				ActiveFamily: activeFam,
				Dial:         false,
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
			return cmp.Compare(a.Family, b.Family)
		})
		out = append(out, control.LinkReport{NodeID: id, Links: ls})
	}
	return out
}

// SnapshotActiveFamilies returns the selected underlay address family per node pair ("a-b": "v4"|"v6").
func (e *Engine) SnapshotActiveFamilies() map[string]string {
	e.mu.Lock()
	defer e.mu.Unlock()
	out := make(map[string]string, len(e.linkFamilies))
	for pk, st := range e.linkFamilies {
		if st.activeFamily != "" {
			out[fmt.Sprintf("%d-%d", pk.a, pk.b)] = st.activeFamily
		}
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

func (e *Engine) evalFamilyLinkLocked(u, v uint8, family string, enforceMaxLoss bool) (rtt, loss, loadUtil, cost float64, ok bool) {
	if len(e.allowed) > 0 {
		if _, exists := e.allowed[makePair(u, v)]; !exists {
			return 0, 0, 0, 0, false
		}
	}
	uv, hasUV := e.links[edgeKey{u, v, family}]
	vu, hasVU := e.links[edgeKey{v, u, family}]
	if !hasUV && !hasVU {
		return 0, 0, 0, 0, false
	}
	if (hasUV && !uv.Up) || (hasVU && !vu.Up) {
		return 0, 0, 0, 0, false
	}
	var p95, jitter float64
	if hasUV {
		rtt = max(rtt, uv.RTTP50Ms)
		p95 = max(p95, uv.RTTP95Ms)
		jitter = max(jitter, uv.JitterMs)
		loss = max(loss, uv.LossPct)
	}
	if hasVU {
		rtt = max(rtt, vu.RTTP50Ms)
		p95 = max(p95, vu.RTTP95Ms)
		jitter = max(jitter, vu.JitterMs)
		loss = max(loss, vu.LossPct)
	}
	if enforceMaxLoss && loss > e.policy.MaxLossPct {
		return rtt, loss, 0, 0, false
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
	tail := max(0.0, p95-rtt)
	cost = rtt + e.policy.TailWeight*tail + e.policy.JitterWeight*jitter + e.policy.LossWeight*loss + e.policy.LoadWeight*loadUtil
	if cost < 0.01 {
		cost = 0.01
	}
	return rtt, loss, loadUtil, cost, true
}

func (e *Engine) recomputeLinkFamiliesLocked(now time.Time) []RouteEvent {
	pairSet := make(map[pairKey]struct{}, len(e.allowed)+len(e.links))
	for pk := range e.allowed {
		pairSet[pk] = struct{}{}
	}
	for ek := range e.links {
		if ek.from != ek.to {
			pairSet[makePair(ek.from, ek.to)] = struct{}{}
		}
	}
	pairs := slices.SortedFunc(maps.Keys(pairSet), func(x, y pairKey) int {
		if x.a != y.a {
			return cmp.Compare(x.a, y.a)
		}
		return cmp.Compare(x.b, y.b)
	})

	familyHysteresis := min(e.policy.HysteresisRatio, 0.15)
	var events []RouteEvent

	for _, pk := range pairs {
		pickBest := func(enforceMaxLoss bool) (string, float64, bool) {
			_, _, _, c4, ok4 := e.evalFamilyLinkLocked(pk.a, pk.b, control.LinkFamilyV4, enforceMaxLoss)
			_, _, _, c6, ok6 := e.evalFamilyLinkLocked(pk.a, pk.b, control.LinkFamilyV6, enforceMaxLoss)
			switch {
			case ok4 && ok6:
				if c6 < c4 {
					return control.LinkFamilyV6, c6, true
				}
				return control.LinkFamilyV4, c4, true
			case ok4:
				return control.LinkFamilyV4, c4, true
			case ok6:
				return control.LinkFamilyV6, c6, true
			default:
				return "", 0, false
			}
		}

		relaxedLoss := false
		candFam, candCost, ok := pickBest(true)
		if !ok {
			relaxedLoss = true
			candFam, candCost, ok = pickBest(false)
		}
		if !ok {
			continue
		}

		st := e.linkFamilies[pk]
		if st == nil {
			st = &linkFamilyState{}
			e.linkFamilies[pk] = st
		}

		if st.activeFamily == "" {
			st.activeFamily = candFam
			st.switchedAt = now
			st.degradeSince = time.Time{}
			st.degradeTarget = ""
			continue
		}

		_, _, _, curCost, curOK := e.evalFamilyLinkLocked(pk.a, pk.b, st.activeFamily, !relaxedLoss)
		if !curOK {
			oldFam := st.activeFamily
			st.activeFamily = candFam
			st.switchedAt = now
			st.degradeSince = time.Time{}
			st.degradeTarget = ""
			ev := RouteEvent{
				Timestamp: now,
				SrcNode:   pk.a,
				DstNode:   pk.b,
				Reason:    fmt.Sprintf("underlay failed, switched (%s -> %s)", oldFam, candFam),
			}
			e.recordEventLocked(ev)
			events = append(events, ev)
			continue
		}

		if candFam == st.activeFamily {
			st.degradeSince = time.Time{}
			st.degradeTarget = ""
			continue
		}
		if !st.switchedAt.IsZero() && now.Sub(st.switchedAt) < e.policy.HoldDown {
			continue
		}
		if candCost <= curCost*(1.0-familyHysteresis) {
			if st.degradeTarget != candFam {
				st.degradeSince = now
				st.degradeTarget = candFam
			} else if now.Sub(st.degradeSince) >= e.policy.DegradeConfirm {
				oldFam := st.activeFamily
				st.activeFamily = candFam
				st.switchedAt = now
				st.degradeSince = time.Time{}
				st.degradeTarget = ""
				ev := RouteEvent{
					Timestamp: now,
					SrcNode:   pk.a,
					DstNode:   pk.b,
					Reason:    fmt.Sprintf("underlay switched (%s -> %s, %.1f -> %.1f)", oldFam, candFam, curCost, candCost),
				}
				e.recordEventLocked(ev)
				events = append(events, ev)
			}
		} else {
			st.degradeSince = time.Time{}
			st.degradeTarget = ""
		}
	}
	return events
}

// linkStatsLocked returns the base cost between u and v using the selected family
// (or falling back to the alternate family if the selected one is down).
func (e *Engine) linkStatsLocked(u, v uint8, enforceMaxLoss bool) (baseCost float64, ok bool) {
	pk := makePair(u, v)
	if active := e.activeFamilyLocked(pk); active != "" {
		if _, _, _, c, ok := e.evalFamilyLinkLocked(u, v, active, enforceMaxLoss); ok {
			return c, true
		}
		alt := control.LinkFamilyV6
		if active == control.LinkFamilyV6 {
			alt = control.LinkFamilyV4
		}
		if _, _, _, c, ok := e.evalFamilyLinkLocked(u, v, alt, enforceMaxLoss); ok {
			return c, true
		}
		return 0, false
	}

	_, _, _, c4, ok4 := e.evalFamilyLinkLocked(u, v, control.LinkFamilyV4, enforceMaxLoss)
	_, _, _, c6, ok6 := e.evalFamilyLinkLocked(u, v, control.LinkFamilyV6, enforceMaxLoss)
	switch {
	case ok4 && ok6:
		if c6 < c4 {
			return c6, true
		}
		return c4, true
	case ok4:
		return c4, true
	case ok6:
		return c6, true
	default:
		return 0, false
	}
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
	cost, ok := e.linkStatsLocked(u, v, enforceMaxLoss)
	if !ok {
		return 0, false
	}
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
	if len(path) == 0 || len(path) > wire.MaxHops || path[len(path)-1] != dstID {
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

func mergeExcluded(base map[uint8]bool, avoid []uint8) map[uint8]bool {
	if len(base) == 0 && len(avoid) == 0 {
		return nil
	}
	out := make(map[uint8]bool, len(base)+len(avoid))
	maps.Copy(out, base)
	for _, id := range avoid {
		out[id] = true
	}
	return out
}

func (e *Engine) pathSatisfiesPolicyLocked(path []uint8, pp *PathPolicy) bool {
	if pp == nil {
		return true
	}
	if len(path) == 0 || len(path) > wire.MaxHops {
		return false
	}
	mids := path[:len(path)-1]
	viaIdx := 0
	for _, hop := range mids {
		if slices.Contains(pp.Avoid, hop) {
			return false
		}
		if viaIdx < len(pp.Via) && hop == pp.Via[viaIdx] {
			viaIdx++
		}
	}
	return viaIdx == len(pp.Via)
}

func (e *Engine) computeViaPathLocked(a, b uint8, via []uint8, excluded map[uint8]bool, allowRelayForDomestic, allowStandby, enforceMaxLoss bool) (path []uint8, cost float64, ok bool) {
	if len(via) == 0 {
		return e.dijkstraBoundedLocked(a, b, excluded, allowRelayForDomestic, allowStandby, enforceMaxLoss, wire.MaxHops)
	}
	nodeA := e.nodes[a]
	nodeB := e.nodes[b]
	if nodeA == nil || nodeB == nil {
		return nil, 0, false
	}
	for _, w := range via {
		if excluded[w] {
			return nil, 0, false
		}
		nodeW := e.nodes[w]
		if !e.transitAllowedLocked(nodeA, nodeB, nodeW, true, true) {
			return nil, 0, false
		}
	}

	stops := make([]uint8, 0, len(via)+2)
	stops = append(stops, a)
	stops = append(stops, via...)
	stops = append(stops, b)

	visited := map[uint8]bool{a: true}
	combined := make([]uint8, 0, wire.MaxHops)
	totalCost := 0.0

	for idx := range len(stops) - 1 {
		segSrc := stops[idx]
		segDst := stops[idx+1]
		remSegs := len(stops) - 2 - idx
		segMaxHops := wire.MaxHops - len(combined) - remSegs
		if segMaxHops <= 0 {
			return nil, 0, false
		}

		segExcl := make(map[uint8]bool, len(excluded)+len(visited)+remSegs)
		maps.Copy(segExcl, excluded)
		for id := range visited {
			if id != segSrc {
				segExcl[id] = true
			}
		}
		for _, future := range stops[idx+2:] {
			segExcl[future] = true
		}

		segPath, segCost, segOK := e.dijkstraBoundedLocked(segSrc, segDst, segExcl, allowRelayForDomestic, allowStandby, enforceMaxLoss, segMaxHops)
		if !segOK {
			return nil, 0, false
		}
		combined = append(combined, segPath...)
		for _, hop := range segPath {
			visited[hop] = true
		}
		totalCost += segCost
		if segDst != b {
			if nw := e.nodes[segDst]; nw != nil {
				totalCost += nw.QuotaPenalty
			}
		}
	}
	return combined, totalCost, true
}

func (e *Engine) tryTierLocked(a, b uint8, via []uint8, excluded map[uint8]bool, allowRelayOnFirstPass, allowStandby, enforceMaxLoss bool) (path []uint8, cost float64, ok bool) {
	path, cost, ok = e.computeViaPathLocked(a, b, via, excluded, allowRelayOnFirstPass, allowStandby, enforceMaxLoss)
	if !ok && !allowRelayOnFirstPass {
		path, cost, ok = e.computeViaPathLocked(a, b, via, excluded, true, allowStandby, enforceMaxLoss)
	}
	return path, cost, ok
}

func (e *Engine) computePolicyPathLocked(a, b uint8, pp *PathPolicy, baseExcluded map[uint8]bool, allowRelayOnFirstPass bool) (path []uint8, cost float64, usedStandby bool, relaxedLoss bool, compliant bool, ok bool) {
	tryCandidateSet := func(allowStandby, enforceMaxLoss bool) ([]uint8, float64, bool, bool) {
		if pp == nil {
			p, c, ok := e.tryTierLocked(a, b, nil, baseExcluded, allowRelayOnFirstPass, allowStandby, enforceMaxLoss)
			return p, c, true, ok
		}
		withAvoid := mergeExcluded(baseExcluded, pp.Avoid)
		if pp.Mode == PathPolicyStrict {
			p, c, ok := e.tryTierLocked(a, b, pp.Via, withAvoid, allowRelayOnFirstPass, allowStandby, enforceMaxLoss)
			return p, c, true, ok
		}
		// Prefer mode:
		// 1) satisfy both via and avoid
		if p, c, ok := e.tryTierLocked(a, b, pp.Via, withAvoid, allowRelayOnFirstPass, allowStandby, enforceMaxLoss); ok {
			return p, c, true, true
		}
		// 2) relax via, keep avoid
		if len(pp.Via) > 0 && len(pp.Avoid) > 0 {
			if p, c, ok := e.tryTierLocked(a, b, nil, withAvoid, allowRelayOnFirstPass, allowStandby, enforceMaxLoss); ok {
				return p, c, false, true
			}
		}
		// 3) relax both via and avoid
		if p, c, ok := e.tryTierLocked(a, b, nil, baseExcluded, allowRelayOnFirstPass, allowStandby, enforceMaxLoss); ok {
			return p, c, false, true
		}
		return nil, 0, false, false
	}

	type tier struct {
		allowStandby   bool
		enforceMaxLoss bool
		relaxedLoss    bool
	}
	tiers := [...]tier{
		{allowStandby: false, enforceMaxLoss: true, relaxedLoss: false},
		{allowStandby: false, enforceMaxLoss: false, relaxedLoss: true},
		{allowStandby: true, enforceMaxLoss: true, relaxedLoss: false},
		{allowStandby: true, enforceMaxLoss: false, relaxedLoss: true},
	}
	for _, t := range tiers {
		if p, c, comp, found := tryCandidateSet(t.allowStandby, t.enforceMaxLoss); found {
			return p, c, e.pathUsesStandbyLocked(p), t.relaxedLoss, comp, true
		}
	}
	return nil, 0, false, false, false, false
}

type hopState struct {
	node uint8
	hops int
}

func (e *Engine) dijkstraBoundedLocked(srcID, dstID uint8, excluded map[uint8]bool, allowRelayForDomestic, allowStandby, enforceMaxLoss bool, maxHops int) (path []uint8, cost float64, ok bool) {
	if maxHops <= 0 {
		return nil, 0, false
	}
	src := e.nodes[srcID]
	dst := e.nodes[dstID]
	if src == nil || dst == nil || srcID == dstID {
		return nil, 0, false
	}

	start := hopState{node: srcID, hops: 0}
	dist := map[hopState]float64{start: 0}
	prev := make(map[hopState]hopState)
	visited := make(map[hopState]bool)

	for {
		var u hopState
		best := math.Inf(1)
		found := false
		for st, d := range dist {
			if visited[st] {
				continue
			}
			if d < best || (d == best && st.hops < u.hops) {
				best = d
				u = st
				found = true
			}
		}
		if !found {
			break
		}
		visited[u] = true
		if u.hops >= maxHops || u.node == dstID {
			continue
		}

		for vID, vNode := range e.nodes {
			if vID == u.node {
				continue
			}
			if vID != dstID {
				if excluded[vID] || !e.transitAllowedLocked(src, dst, vNode, allowRelayForDomestic, allowStandby) {
					continue
				}
			}
			ec, edgeOK := e.edgeCostLocked(u.node, vID, dstID, enforceMaxLoss)
			if !edgeOK {
				continue
			}
			ns := hopState{node: vID, hops: u.hops + 1}
			if visited[ns] {
				continue
			}
			nd := best + ec
			if cur, seen := dist[ns]; !seen || nd < cur {
				dist[ns] = nd
				prev[ns] = u
			}
		}
	}

	var bestEnd hopState
	bestCost := math.Inf(1)
	foundEnd := false
	for h := 1; h <= maxHops; h++ {
		end := hopState{node: dstID, hops: h}
		if d, exists := dist[end]; exists {
			if d < bestCost || (d == bestCost && h < bestEnd.hops) {
				bestCost = d
				bestEnd = end
				foundEnd = true
			}
		}
	}
	if !foundEnd {
		return nil, 0, false
	}

	rev := make([]uint8, 0, bestEnd.hops)
	for cur := bestEnd; cur != start; cur = prev[cur] {
		rev = append(rev, cur.node)
	}
	slices.Reverse(rev)
	return rev, bestCost, true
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
	newEvents := e.recomputeLinkFamiliesLocked(now)

	for i := range len(edgeIDs) {
		for j := i + 1; j < len(edgeIDs); j++ {
			a, b := edgeIDs[i], edgeIDs[j]
			pk := pairKey{a, b}

			var pp *PathPolicy
			if p, exists := e.pathPolicies[pk]; exists {
				pp = &p
			}
			cand, candCost, candStandby, candRelaxedLoss, candCompliant, ok := e.computePolicyPathLocked(a, b, pp, nil, false)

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
				curCompliant := e.pathSatisfiesPolicyLocked(st.primary, pp)
				curCost, curOK := e.evalPathLocked(a, b, st.primary, !candRelaxedLoss, curUsesStandby)
				if pp != nil && pp.Mode == PathPolicyStrict && !curCompliant {
					curOK = false
				}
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
						(curUsesStandby == candStandby && !curCompliant && candCompliant) ||
						(curUsesStandby == candStandby && curCompliant == candCompliant && candCost <= curCost*(1.0-e.policy.HysteresisRatio))
					if better {
						if !slices.Equal(st.degradeTarget, cand) {
							st.degradeSince = now
							st.degradeTarget = slices.Clone(cand)
						} else if now.Sub(st.degradeSince) >= e.policy.DegradeConfirm {
							selected = cand
							switch {
							case curUsesStandby && !candStandby:
								switchReason = fmt.Sprintf("primary relay recovered from standby (%.1f -> %.1f)", curCost, candCost)
							case !curCompliant && candCompliant:
								switchReason = fmt.Sprintf("path policy satisfied (%.1f -> %.1f)", curCost, candCost)
							default:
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

			// Compute node-disjoint backup path against current primary intermediates with hysteresis.
			var backup []uint8
			if len(st.primary) > 0 {
				excluded := make(map[uint8]bool)
				for _, hop := range st.primary[:len(st.primary)-1] {
					if pp != nil && pp.Mode == PathPolicyStrict && slices.Contains(pp.Via, hop) {
						continue
					}
					excluded[hop] = true
				}
				if len(excluded) > 0 {
					activeExcluded := excluded
					candBackup, candCost, candStandby, _, _, bok := e.computePolicyPathLocked(a, b, pp, excluded, true)
					if !bok && len(excluded) > 1 && (pp == nil || pp.Mode != PathPolicyStrict || !slices.Contains(pp.Via, st.primary[0])) {
						// Fall back to excluding only the first hop.
						activeExcluded = map[uint8]bool{st.primary[0]: true}
						candBackup, candCost, candStandby, _, _, bok = e.computePolicyPathLocked(a, b, pp, activeExcluded, true)
					}
					backup = e.selectBackupWithHysteresisLocked(a, b, pp, activeExcluded, st.backup, candBackup, candCost, candStandby, bok)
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

func (e *Engine) selectBackupWithHysteresisLocked(
	a, b uint8,
	pp *PathPolicy,
	activeExcluded map[uint8]bool,
	oldBackup, candBackup []uint8,
	candCost float64,
	candStandby, candOK bool,
) []uint8 {
	if !candOK || len(candBackup) == 0 {
		return nil
	}
	if len(oldBackup) == 0 || slices.Equal(oldBackup, candBackup) {
		return candBackup
	}
	for _, hop := range oldBackup[:len(oldBackup)-1] {
		if activeExcluded[hop] {
			return candBackup
		}
	}
	if pp != nil && pp.Mode == PathPolicyStrict && !e.pathSatisfiesPolicyLocked(oldBackup, pp) {
		return candBackup
	}
	oldStandby := e.pathUsesStandbyLocked(oldBackup)
	oldCost, oldOK := e.evalPathLocked(a, b, oldBackup, false, true)
	if !oldOK {
		return candBackup
	}
	if oldStandby && !candStandby {
		return candBackup
	}
	if oldStandby == candStandby && candCost <= oldCost*(1.0-e.policy.HysteresisRatio) {
		return candBackup
	}
	return oldBackup
}
