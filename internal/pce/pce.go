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

const (
	MaxEvents            = 200
	defaultSuspectWindow = 10 * time.Second
	defaultSuspectTTL    = 15 * time.Second
)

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

const (
	tmOverseaOnly     uint8 = 0
	tmDomesticOnly    uint8 = 1
	tmDomesticOrRelay uint8 = 2
	tmAny             uint8 = 3
)

type graphEdge struct {
	to       uint8
	baseCost float64
}

type pceGraph struct {
	present   [256]bool
	role      [256]control.Role
	nodeQuota [256]float64
	blocked   [256]bool
	standby   [256]bool
	suspect   [256]bool
	adj       [2][256][]graphEdge
	edgeOK    [2][256][256]bool
	edgeBase  [2][256][256]float64
}

func transitModeFor(srcRole, dstRole control.Role, allowRelayForDomestic bool) uint8 {
	if srcRole == control.RoleOversea && dstRole == control.RoleOversea {
		return tmOverseaOnly
	}
	if srcRole == control.RoleDomestic && dstRole == control.RoleDomestic {
		if allowRelayForDomestic {
			return tmDomesticOrRelay
		}
		return tmDomesticOnly
	}
	return tmAny
}

func (g *pceGraph) transitOK(u, mode uint8, allowStandby bool) bool {
	if !g.present[u] || g.blocked[u] {
		return false
	}
	if g.standby[u] && !allowStandby {
		return false
	}
	switch mode {
	case tmOverseaOnly:
		return g.role[u] == control.RoleOversea
	case tmDomesticOnly:
		return g.role[u] == control.RoleDomestic
	case tmDomesticOrRelay:
		return g.role[u] == control.RoleDomestic || g.role[u] == control.RoleRelay
	default:
		return true
	}
}

type hopDPResult struct {
	dist   [wire.MaxHops + 1][256]float64
	parent [wire.MaxHops + 1][256]uint8
}

type dpCacheKey struct {
	mode     uint8
	standby  bool
	lossMode uint8
	e0       uint8
	e1       uint8
	e2       uint8
}

func makeDPKey(mode uint8, standby bool, lossMode uint8, excl []uint8) (dpCacheKey, bool) {
	if len(excl) > 3 {
		return dpCacheKey{}, false
	}
	k := dpCacheKey{mode: mode, standby: standby, lossMode: lossMode}
	var arr [3]uint8
	copy(arr[:], excl)
	// Sort descending so non-zero IDs are packed in e0, e1, e2 (0 is unused sentinel).
	if arr[0] < arr[1] {
		arr[0], arr[1] = arr[1], arr[0]
	}
	if arr[1] < arr[2] {
		arr[1], arr[2] = arr[2], arr[1]
	}
	if arr[0] < arr[1] {
		arr[0], arr[1] = arr[1], arr[0]
	}
	k.e0, k.e1, k.e2 = arr[0], arr[1], arr[2]
	return k, true
}

func runHopDP(g *pceGraph, src, transitMode uint8, allowStandby bool, lossMode uint8, excl *[256]bool, maxHops int, out *hopDPResult) {
	if maxHops <= 0 || maxHops > wire.MaxHops || !g.present[src] {
		for h := 0; h <= maxHops && h <= wire.MaxHops; h++ {
			for i := range 256 {
				out.dist[h][i] = math.Inf(1)
			}
		}
		return
	}
	inf := math.Inf(1)
	for h := range maxHops + 1 {
		for i := range 256 {
			out.dist[h][i] = inf
		}
	}
	out.dist[0][src] = 0

	var front, nextFront [256]uint8
	var inNext [256]bool
	frontLen := 1
	front[0] = src

	for h := range maxHops {
		nextLen := 0
		adjLM := &g.adj[lossMode]
		for fi := range frontLen {
			u := front[fi]
			du := out.dist[h][u]
			if h > 0 {
				if (excl != nil && excl[u]) || !g.transitOK(u, transitMode, allowStandby) {
					continue
				}
				du += g.nodeQuota[u]
			}
			for _, ed := range adjLM[u] {
				if ed.to == src {
					continue
				}
				nd := du + ed.baseCost
				if nd < out.dist[h+1][ed.to] {
					out.dist[h+1][ed.to] = nd
					out.parent[h+1][ed.to] = u
					if !inNext[ed.to] {
						inNext[ed.to] = true
						nextFront[nextLen] = ed.to
						nextLen++
					}
				}
			}
		}
		if nextLen == 0 {
			break
		}
		for ni := range nextLen {
			inNext[nextFront[ni]] = false
		}
		copy(front[:nextLen], nextFront[:nextLen])
		frontLen = nextLen
	}
}

func reconstructHopPath(res *hopDPResult, src, dst uint8, maxHops int) ([]uint8, float64, bool) {
	if src == dst || maxHops <= 0 {
		return nil, 0, false
	}
	bestH := 0
	bestCost := math.Inf(1)
	for h := 1; h <= maxHops; h++ {
		if d := res.dist[h][dst]; d < bestCost {
			bestCost = d
			bestH = h
		}
	}
	if bestH == 0 {
		return nil, 0, false
	}
	path := make([]uint8, bestH)
	cur := dst
	for h := bestH; h >= 1; h-- {
		path[h-1] = cur
		cur = res.parent[h][cur]
	}
	return path, bestCost, true
}

// Engine holds the global network graph and computes symmetric primary/backup paths.
type Engine struct {
	mu                 sync.Mutex
	policy             Policy
	nodes              map[uint8]*NodeSpec
	allowed            map[pairKey]LinkSpec
	pathPolicies       map[pairKey]PathPolicy
	links              map[edgeKey]control.LinkMetrics
	linkFamilies       map[pairKey]*linkFamilyState
	pairs              map[pairKey]*pairState
	events             []RouteEvent
	autoDrained        map[uint8]bool
	manualDrainReason  map[uint8]string
	onlineNodes        map[uint8]bool
	everOnline         map[uint8]bool
	recentDownByTarget map[uint8]map[uint8]time.Time
	suspectUntil       map[uint8]time.Time
	suspectNodes       []uint8
	lastComputeNow     time.Time

	// Reusable scratch buffers for zero-alloc flat-array hop-DP inside ComputeAll.
	graph      pceGraph
	graphNodes []uint8
	dpPool     []hopDPResult
	dpPoolUsed int
	dpCache    map[dpCacheKey]*hopDPResult
	dpScratch  hopDPResult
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
		policy:             policy,
		nodes:              make(map[uint8]*NodeSpec),
		allowed:            make(map[pairKey]LinkSpec),
		pathPolicies:       make(map[pairKey]PathPolicy),
		links:              make(map[edgeKey]control.LinkMetrics),
		linkFamilies:       make(map[pairKey]*linkFamilyState),
		pairs:              make(map[pairKey]*pairState),
		autoDrained:        make(map[uint8]bool),
		manualDrainReason:  make(map[uint8]string),
		onlineNodes:        make(map[uint8]bool),
		everOnline:         make(map[uint8]bool),
		recentDownByTarget: make(map[uint8]map[uint8]time.Time),
		suspectUntil:       make(map[uint8]time.Time),
		dpCache:            make(map[dpCacheKey]*hopDPResult, 16),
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
// HasNode reports whether nodeID exists in the engine configuration.
func (e *Engine) HasNode(nodeID uint8) bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	_, ok := e.nodes[nodeID]
	return ok
}

// NodeCount returns the number of nodes currently registered in the engine.
func (e *Engine) NodeCount() int {
	e.mu.Lock()
	defer e.mu.Unlock()
	return len(e.nodes)
}

func (e *Engine) isListenerLocked(nodeID uint8) bool {
	if len(e.allowed) == 0 {
		return true
	}
	for _, l := range e.allowed {
		if l.Listener == nodeID {
			return true
		}
	}
	return false
}

// UpdateNodeRuntime updates runtime metadata for a node during registration.
// When the engine already has configured nodes, unknown node IDs are rejected (returns false),
// and pre-configured Name, Role, Prefixes, and Endpoint fields are NEVER overwritten by agents.
func (e *Engine) UpdateNodeRuntime(nodeID uint8, name string, role control.Role, endpoint string, prefixes []string) bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	n, ok := e.nodes[nodeID]
	if !ok {
		if len(e.nodes) > 0 {
			return false
		}
		e.nodes[nodeID] = &NodeSpec{
			NodeID:   nodeID,
			Name:     name,
			Role:     role,
			Endpoint: endpoint,
			Prefixes: slices.Clone(prefixes),
		}
		return true
	}
	if n.Name == "" && name != "" {
		n.Name = name
	}
	if n.Role == "" && role != "" {
		n.Role = role
	}
	if n.Endpoint == "" && endpoint != "" && e.isListenerLocked(nodeID) {
		n.Endpoint = endpoint
	}
	return true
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

// ValidatePathPolicies validates and normalizes path policies without mutating engine state.
func ValidatePathPolicies(policies []PathPolicy) (map[pairKey]PathPolicy, error) {
	next := make(map[pairKey]PathPolicy, len(policies))
	for i, p := range policies {
		if !validNodeID(p.SrcNode) || !validNodeID(p.DstNode) || p.SrcNode == p.DstNode {
			return nil, fmt.Errorf("pce: path_policies[%d]: invalid src/dst (%d, %d)", i, p.SrcNode, p.DstNode)
		}
		mode := p.Mode
		if mode == "" {
			mode = PathPolicyPrefer
		}
		if mode != PathPolicyPrefer && mode != PathPolicyStrict {
			return nil, fmt.Errorf("pce: path_policies[%d]: invalid mode %q", i, p.Mode)
		}
		if len(p.Via) > wire.MaxHops-1 {
			return nil, fmt.Errorf("pce: path_policies[%d]: via exceeds max %d waypoints", i, wire.MaxHops-1)
		}
		pk := makePair(p.SrcNode, p.DstNode)
		if _, dup := next[pk]; dup {
			return nil, fmt.Errorf("pce: path_policies[%d]: duplicate policy for pair (%d, %d)", i, pk.a, pk.b)
		}

		viaSet := make(map[uint8]bool, len(p.Via))
		for _, id := range p.Via {
			if !validNodeID(id) || id == p.SrcNode || id == p.DstNode {
				return nil, fmt.Errorf("pce: path_policies[%d]: invalid via node %d", i, id)
			}
			if viaSet[id] {
				return nil, fmt.Errorf("pce: path_policies[%d]: duplicate via node %d", i, id)
			}
			viaSet[id] = true
		}

		avoid := slices.Clone(p.Avoid)
		for _, id := range avoid {
			if !validNodeID(id) || id == p.SrcNode || id == p.DstNode {
				return nil, fmt.Errorf("pce: path_policies[%d]: invalid avoid node %d", i, id)
			}
			if viaSet[id] {
				return nil, fmt.Errorf("pce: path_policies[%d]: node %d cannot appear in both via and avoid", i, id)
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
	return next, nil
}

// SetPathPolicies validates and atomically replaces all per-pair Waypoint/Avoid policies.
func (e *Engine) SetPathPolicies(policies []PathPolicy) error {
	next, err := ValidatePathPolicies(policies)
	if err != nil {
		return err
	}
	e.mu.Lock()
	e.pathPolicies = next
	e.mu.Unlock()
	return nil
}

func fillPolicyDefaults(policy Policy) Policy {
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
	return policy
}

// ReloadConfig validates and atomically applies updated policy, nodes, allowed links, and path policies.
// Runtime drain and auto-drain flags are preserved for existing nodes unless spec.Drain is explicitly true.
func (e *Engine) ReloadConfig(policy Policy, nodes []NodeSpec, allowed []LinkSpec, pathPolicies []PathPolicy, now time.Time) (removedNodeIDs []uint8, err error) {
	nextPolicies, err := ValidatePathPolicies(pathPolicies)
	if err != nil {
		return nil, err
	}
	nextPolicy := fillPolicyDefaults(policy)

	nextNodes := make(map[uint8]*NodeSpec, len(nodes))
	for _, n := range nodes {
		if !validNodeID(n.NodeID) {
			return nil, fmt.Errorf("pce: invalid node_id %d in reload config", n.NodeID)
		}
		cp := n
		cp.Prefixes = slices.Clone(n.Prefixes)
		nextNodes[n.NodeID] = &cp
	}

	nextAllowed := make(map[pairKey]LinkSpec, len(allowed))
	for _, l := range allowed {
		if l.Dialer != 0 && l.Listener != 0 && l.Dialer != l.Listener {
			nextAllowed[makePair(l.Dialer, l.Listener)] = l
		}
	}

	e.mu.Lock()
	defer e.mu.Unlock()

	if now.IsZero() {
		now = time.Now()
	}

	// Preserve runtime drain and auto-drain state for surviving nodes.
	for id, next := range nextNodes {
		if prev, ok := e.nodes[id]; ok {
			if prev.Drain && !next.Drain {
				next.Drain = true
			} else if next.Drain {
				// Explicit config drain supersedes auto-drain ownership.
				delete(e.autoDrained, id)
			}
		} else if next.Drain {
			delete(e.autoDrained, id)
		}
	}

	// Identify removed nodes and clean up their runtime state.
	for id := range e.nodes {
		if _, kept := nextNodes[id]; !kept {
			removedNodeIDs = append(removedNodeIDs, id)
			delete(e.autoDrained, id)
			delete(e.manualDrainReason, id)
			delete(e.onlineNodes, id)
			delete(e.everOnline, id)
			delete(e.suspectUntil, id)
			delete(e.recentDownByTarget, id)
		}
	}
	slices.Sort(removedNodeIDs)
	if len(removedNodeIDs) > 0 {
		removedSet := make(map[uint8]bool, len(removedNodeIDs))
		for _, id := range removedNodeIDs {
			removedSet[id] = true
		}
		for target, reporters := range e.recentDownByTarget {
			for r := range reporters {
				if removedSet[r] {
					delete(reporters, r)
				}
			}
			if len(reporters) == 0 {
				delete(e.recentDownByTarget, target)
			}
		}
		for k := range e.links {
			if removedSet[k.from] || removedSet[k.to] {
				delete(e.links, k)
			}
		}
		for pk := range e.linkFamilies {
			if removedSet[pk.a] || removedSet[pk.b] {
				delete(e.linkFamilies, pk)
			}
		}
		for pk := range e.pairs {
			if removedSet[pk.a] || removedSet[pk.b] {
				delete(e.pairs, pk)
			}
		}
	}

	// Prune link metrics / family state for pairs removed from allowed links.
	for pk := range e.linkFamilies {
		if _, ok := nextAllowed[pk]; !ok {
			delete(e.linkFamilies, pk)
		}
	}
	if len(nextAllowed) > 0 {
		for k := range e.links {
			if _, ok := nextAllowed[makePair(k.from, k.to)]; !ok {
				delete(e.links, k)
			}
		}
	}

	e.policy = nextPolicy
	e.nodes = nextNodes
	e.allowed = nextAllowed
	e.pathPolicies = nextPolicies
	e.recordEventLocked(RouteEvent{
		Timestamp: now,
		Reason: fmt.Sprintf("config reloaded (nodes=%d, links=%d, path_policies=%d, removed=%d)",
			len(nextNodes), len(nextAllowed), len(nextPolicies), len(removedNodeIDs)),
	})
	return removedNodeIDs, nil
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

// SnapshotManualDrains returns a map of nodeID -> reason for active manual operator drains.
func (e *Engine) SnapshotManualDrains() map[uint8]string {
	e.mu.Lock()
	defer e.mu.Unlock()
	if len(e.manualDrainReason) == 0 {
		return nil
	}
	out := make(map[uint8]string, len(e.manualDrainReason))
	for id, reason := range e.manualDrainReason {
		if n := e.nodes[id]; n != nil && n.Drain && !e.autoDrained[id] {
			out[id] = reason
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

// SyncManualDrains reconciles standby manual drain state with the leader's replicated snapshot.
// Auto-drains initiated locally on this controller are preserved unless overridden by a manual drain.
func (e *Engine) SyncManualDrains(drains map[uint8]string, now time.Time) bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	if now.IsZero() {
		now = time.Now()
	}
	changed := false

	// Apply leader's manual drains.
	for id, reason := range drains {
		n := e.nodes[id]
		if n == nil {
			continue
		}
		delete(e.autoDrained, id)
		prevReason, hadManual := e.manualDrainReason[id]
		e.manualDrainReason[id] = reason
		if !n.Drain || !hadManual || prevReason != reason {
			if !n.Drain {
				n.Drain = true
				msg := fmt.Sprintf("node %d (%s) drained (replicated)", id, n.Name)
				if reason != "" {
					msg += ": " + reason
				}
				e.recordEventLocked(RouteEvent{Timestamp: now, SrcNode: id, Reason: msg})
			}
			changed = true
		}
	}

	// Clear manual drains no longer present on leader.
	for id := range e.manualDrainReason {
		if _, keep := drains[id]; keep {
			continue
		}
		delete(e.manualDrainReason, id)
		if n := e.nodes[id]; n != nil && n.Drain && !e.autoDrained[id] {
			n.Drain = false
			e.recordEventLocked(RouteEvent{
				Timestamp: now,
				SrcNode:   id,
				Reason:    fmt.Sprintf("node %d (%s) undrained (replicated)", id, n.Name),
			})
			changed = true
		}
	}
	return changed
}

// SetDrain marks a node drained or active for graceful maintenance (manual operator override).
func (e *Engine) SetDrain(nodeID uint8, drain bool, reason string, now time.Time) bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	n, ok := e.nodes[nodeID]
	if !ok {
		return false
	}
	delete(e.autoDrained, nodeID)
	if drain {
		e.manualDrainReason[nodeID] = reason
	} else {
		delete(e.manualDrainReason, nodeID)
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

// SetAutoDrain updates a node's drain flag on behalf of the agent itself (e.g. graceful shutdown).
// Auto-drain never steals ownership from or clears a manual operator drain.
func (e *Engine) SetAutoDrain(nodeID uint8, drain bool, reason string, now time.Time) (ok bool, changed bool) {
	e.mu.Lock()
	defer e.mu.Unlock()
	n, exists := e.nodes[nodeID]
	if !exists {
		return false, false
	}
	if drain {
		if n.Drain {
			return true, false
		}
		n.Drain = true
		e.autoDrained[nodeID] = true
		msg := fmt.Sprintf("node %d (%s) drained (auto)", nodeID, n.Name)
		if reason != "" {
			msg += ": " + reason
		}
		e.recordEventLocked(RouteEvent{
			Timestamp: now,
			SrcNode:   nodeID,
			Reason:    msg,
		})
		return true, true
	}
	if !n.Drain {
		return true, false
	}
	if !e.autoDrained[nodeID] {
		return false, false
	}
	n.Drain = false
	delete(e.autoDrained, nodeID)
	msg := fmt.Sprintf("node %d (%s) undrained (auto)", nodeID, n.Name)
	if reason != "" {
		msg += ": " + reason
	}
	e.recordEventLocked(RouteEvent{
		Timestamp: now,
		SrcNode:   nodeID,
		Reason:    msg,
	})
	return true, true
}

func (e *Engine) pruneRecentDownLocked(target uint8, now time.Time) {
	reporters := e.recentDownByTarget[target]
	if len(reporters) == 0 {
		return
	}
	cutoff := now.Add(-defaultSuspectWindow)
	for reporter, at := range reporters {
		if at.Before(cutoff) {
			delete(reporters, reporter)
		}
	}
	if len(reporters) == 0 {
		delete(e.recentDownByTarget, target)
	}
}

func (e *Engine) markSuspectLocked(target uint8, cnt int, now time.Time) bool {
	newlySuspect := !now.Before(e.suspectUntil[target])
	e.suspectUntil[target] = now.Add(defaultSuspectTTL)
	if newlySuspect {
		name := ""
		if n := e.nodes[target]; n != nil {
			name = n.Name
		}
		e.recordEventLocked(RouteEvent{
			Timestamp: now,
			SrcNode:   target,
			Reason:    fmt.Sprintf("node %d (%s) suspected down (%d neighbor(s) reported link down)", target, name, cnt),
		})
	}
	return true
}

// SetNodeOnline tracks control-plane session presence for auto-drain cleanup and
// offline-correlated suspect-node detection. Disconnecting alone never evicts a node
// (Fail-Static is preserved unless a neighbor also reports its data-plane link down).
func (e *Engine) SetNodeOnline(nodeID uint8, online bool, now time.Time) (changed bool) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if now.IsZero() {
		now = e.lastComputeNow
		if now.IsZero() {
			now = time.Now()
		}
	}
	if online {
		e.everOnline[nodeID] = true
		e.onlineNodes[nodeID] = true
		if _, wasSuspect := e.suspectUntil[nodeID]; wasSuspect {
			delete(e.suspectUntil, nodeID)
			changed = true
		}
		delete(e.recentDownByTarget, nodeID)
		if e.autoDrained[nodeID] {
			delete(e.autoDrained, nodeID)
			if n := e.nodes[nodeID]; n != nil && n.Drain {
				n.Drain = false
				e.recordEventLocked(RouteEvent{
					Timestamp: now,
					SrcNode:   nodeID,
					Reason:    fmt.Sprintf("node %d (%s) undrained (auto): agent re-registered", nodeID, n.Name),
				})
				changed = true
			}
		}
		return changed
	}

	e.onlineNodes[nodeID] = false
	if e.everOnline[nodeID] {
		e.pruneRecentDownLocked(nodeID, now)
		if cnt := len(e.recentDownByTarget[nodeID]); cnt >= 1 {
			return e.markSuspectLocked(nodeID, cnt, now)
		}
	}
	return false
}

func (e *Engine) reporterSeesTargetUpLocked(fromNode, target uint8) bool {
	for _, fam := range [2]string{control.LinkFamilyV4, control.LinkFamilyV6} {
		if m, ok := e.links[edgeKey{from: fromNode, to: target, family: fam}]; ok && m.Up {
			return true
		}
	}
	return false
}

// UpdateLinkReport stores the latest metrics reported by fromNode using the engine's
// last ComputeAll timestamp (or time.Now() if ComputeAll has not yet run).
func (e *Engine) UpdateLinkReport(fromNode uint8, metrics []control.LinkMetrics) (changedUp bool) {
	return e.UpdateLinkReportAt(fromNode, metrics, time.Time{})
}

// UpdateLinkReportAt stores the latest metrics reported by fromNode at timestamp now.
// Returns changedUp=true if any link's Up/Down state or a node's suspect state changed.
func (e *Engine) UpdateLinkReportAt(fromNode uint8, metrics []control.LinkMetrics, now time.Time) (changedUp bool) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if now.IsZero() {
		now = e.lastComputeNow
		if now.IsZero() {
			now = time.Now()
		}
	}

	if _, wasSuspect := e.suspectUntil[fromNode]; wasSuspect {
		delete(e.suspectUntil, fromNode)
		changedUp = true
	}
	delete(e.recentDownByTarget, fromNode)

	var downTargets []uint8
	for _, m := range metrics {
		m.Family = normFamily(m.Family)
		key := edgeKey{from: fromNode, to: m.PeerID, family: m.Family}
		prev, exists := e.links[key]
		if !exists || prev.Up != m.Up {
			changedUp = true
		}
		e.links[key] = m
		if m.Up {
			if reporters := e.recentDownByTarget[m.PeerID]; reporters != nil {
				delete(reporters, fromNode)
				if len(reporters) == 0 {
					delete(e.recentDownByTarget, m.PeerID)
				}
			}
			if _, wasSuspect := e.suspectUntil[m.PeerID]; wasSuspect {
				delete(e.suspectUntil, m.PeerID)
				changedUp = true
			}
		} else if exists && prev.Up {
			if !slices.Contains(downTargets, m.PeerID) {
				downTargets = append(downTargets, m.PeerID)
			}
		}
	}

	for _, target := range downTargets {
		if e.reporterSeesTargetUpLocked(fromNode, target) {
			continue
		}
		reporters := e.recentDownByTarget[target]
		if reporters == nil {
			reporters = make(map[uint8]time.Time)
			e.recentDownByTarget[target] = reporters
		}
		reporters[fromNode] = now
		e.pruneRecentDownLocked(target, now)
		cnt := len(e.recentDownByTarget[target])
		if cnt >= 2 || (cnt >= 1 && e.everOnline[target] && !e.onlineNodes[target]) {
			if e.markSuspectLocked(target, cnt, now) {
				changedUp = true
			}
		}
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

// Policy returns the active scoring and hysteresis policy.
func (e *Engine) Policy() Policy {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.policy
}

// SnapshotAutoDrained returns sorted node IDs currently in auto-drain state.
func (e *Engine) SnapshotAutoDrained() []uint8 {
	e.mu.Lock()
	defer e.mu.Unlock()
	if len(e.autoDrained) == 0 {
		return nil
	}
	out := make([]uint8, 0, len(e.autoDrained))
	for id, active := range e.autoDrained {
		if active {
			out = append(out, id)
		}
	}
	slices.Sort(out)
	return out
}

// SnapshotSuspected returns sorted node IDs currently marked suspected down at now.
func (e *Engine) SnapshotSuspected(now time.Time) []uint8 {
	e.mu.Lock()
	defer e.mu.Unlock()
	if len(e.suspectUntil) == 0 {
		return nil
	}
	var out []uint8
	for id, until := range e.suspectUntil {
		if now.Before(until) {
			out = append(out, id)
		}
	}
	slices.Sort(out)
	return out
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

func (e *Engine) buildGraphLocked(now time.Time) {
	g := &e.graph
	for _, u := range e.graphNodes {
		for lm := range 2 {
			for _, ed := range g.adj[lm][u] {
				g.edgeOK[lm][u][ed.to] = false
				g.edgeBase[lm][u][ed.to] = 0
			}
			g.adj[lm][u] = g.adj[lm][u][:0]
		}
		g.present[u] = false
		g.role[u] = ""
		g.nodeQuota[u] = 0
		g.blocked[u] = false
		g.standby[u] = false
		g.suspect[u] = false
	}

	e.graphNodes = e.graphNodes[:0]
	e.suspectNodes = e.suspectNodes[:0]
	for id, n := range e.nodes {
		e.graphNodes = append(e.graphNodes, id)
		g.present[id] = true
		g.role[id] = n.Role
		g.nodeQuota[id] = n.QuotaPenalty
		g.blocked[id] = n.NoTransit || n.Drain
		g.standby[id] = n.Standby
		if until, ok := e.suspectUntil[id]; ok {
			if now.Before(until) {
				g.suspect[id] = true
				e.suspectNodes = append(e.suspectNodes, id)
			} else {
				delete(e.suspectUntil, id)
			}
		}
	}
	slices.Sort(e.suspectNodes)

	var pairs []pairKey
	if len(e.allowed) > 0 {
		pairs = make([]pairKey, 0, len(e.allowed))
		for pk := range e.allowed {
			pairs = append(pairs, pk)
		}
	} else {
		pairSet := make(map[pairKey]struct{}, len(e.links))
		for ek := range e.links {
			if ek.from != ek.to {
				pairSet[makePair(ek.from, ek.to)] = struct{}{}
			}
		}
		pairs = make([]pairKey, 0, len(pairSet))
		for pk := range pairSet {
			pairs = append(pairs, pk)
		}
	}

	for _, pk := range pairs {
		if !g.present[pk.a] || !g.present[pk.b] {
			continue
		}
		for lm := range 2 {
			enforce := lm == 0
			c, ok := e.linkStatsLocked(pk.a, pk.b, enforce)
			if !ok {
				continue
			}
			g.edgeOK[lm][pk.a][pk.b] = true
			g.edgeBase[lm][pk.a][pk.b] = c
			g.adj[lm][pk.a] = append(g.adj[lm][pk.a], graphEdge{to: pk.b, baseCost: c})

			g.edgeOK[lm][pk.b][pk.a] = true
			g.edgeBase[lm][pk.b][pk.a] = c
			g.adj[lm][pk.b] = append(g.adj[lm][pk.b], graphEdge{to: pk.a, baseCost: c})
		}
	}

	for _, u := range e.graphNodes {
		for lm := range 2 {
			edges := g.adj[lm][u]
			if len(edges) > 1 {
				slices.SortFunc(edges, func(x, y graphEdge) int {
					return cmp.Compare(x.to, y.to)
				})
			}
		}
	}
}

func (e *Engine) evalPathFastLocked(srcID, dstID uint8, path []uint8, enforceMaxLoss, allowStandby bool) (float64, bool) {
	if len(path) == 0 || len(path) > wire.MaxHops || path[len(path)-1] != dstID {
		return 0, false
	}
	g := &e.graph
	if !g.present[srcID] || !g.present[dstID] {
		return 0, false
	}
	lm := uint8(1)
	if enforceMaxLoss {
		lm = 0
	}
	tm := transitModeFor(g.role[srcID], g.role[dstID], true)
	total := 0.0
	cur := srcID
	for i, hop := range path {
		if i < len(path)-1 && !g.transitOK(hop, tm, allowStandby) {
			return 0, false
		}
		if !g.edgeOK[lm][cur][hop] {
			return 0, false
		}
		c := g.edgeBase[lm][cur][hop]
		if hop != dstID {
			c += g.nodeQuota[hop]
		}
		if c < 0.01 {
			c = 0.01
		}
		total += c
		cur = hop
	}
	return total, true
}

func (e *Engine) allocDP() *hopDPResult {
	if e.dpPoolUsed >= len(e.dpPool) {
		e.dpPool = append(e.dpPool, hopDPResult{})
	}
	res := &e.dpPool[e.dpPoolUsed]
	e.dpPoolUsed++
	return res
}

func (e *Engine) queryDirectDP(a, b uint8, allowRelayForDomestic, allowStandby, enforceMaxLoss bool, excl []uint8) ([]uint8, float64, bool) {
	g := &e.graph
	lm := uint8(1)
	if enforceMaxLoss {
		lm = 0
	}
	tm := transitModeFor(g.role[a], g.role[b], allowRelayForDomestic)

	if key, cacheable := makeDPKey(tm, allowStandby, lm, excl); cacheable {
		res, ok := e.dpCache[key]
		if !ok {
			var exclMask [256]bool
			var maskPtr *[256]bool
			if len(excl) > 0 {
				for _, id := range excl {
					exclMask[id] = true
				}
				maskPtr = &exclMask
			}
			res = e.allocDP()
			runHopDP(g, a, tm, allowStandby, lm, maskPtr, wire.MaxHops, res)
			e.dpCache[key] = res
		}
		return reconstructHopPath(res, a, b, wire.MaxHops)
	}

	var exclMask [256]bool
	for _, id := range excl {
		exclMask[id] = true
	}
	runHopDP(g, a, tm, allowStandby, lm, &exclMask, wire.MaxHops, &e.dpScratch)
	return reconstructHopPath(&e.dpScratch, a, b, wire.MaxHops)
}

func (e *Engine) computeViaPathFastLocked(a, b uint8, via []uint8, exclSlice []uint8, exclMask *[256]bool, allowRelayForDomestic, allowStandby, enforceMaxLoss bool) ([]uint8, float64, bool) {
	if len(via) == 0 {
		return e.queryDirectDP(a, b, allowRelayForDomestic, allowStandby, enforceMaxLoss, exclSlice)
	}
	g := &e.graph
	if !g.present[a] || !g.present[b] {
		return nil, 0, false
	}
	validateTM := transitModeFor(g.role[a], g.role[b], true)
	for _, w := range via {
		if (exclMask != nil && exclMask[w]) || !g.transitOK(w, validateTM, true) {
			return nil, 0, false
		}
	}

	lm := uint8(1)
	if enforceMaxLoss {
		lm = 0
	}

	var stopsBuf [wire.MaxHops + 2]uint8
	stopsLen := 0
	stopsBuf[stopsLen] = a
	stopsLen++
	for _, w := range via {
		stopsBuf[stopsLen] = w
		stopsLen++
	}
	stopsBuf[stopsLen] = b
	stopsLen++

	var visited [256]bool
	visited[a] = true
	combined := make([]uint8, 0, wire.MaxHops)
	totalCost := 0.0

	for idx := range stopsLen - 1 {
		segSrc := stopsBuf[idx]
		segDst := stopsBuf[idx+1]
		remSegs := stopsLen - 2 - idx
		segMaxHops := wire.MaxHops - len(combined) - remSegs
		if segMaxHops <= 0 {
			return nil, 0, false
		}

		var segExcl [256]bool
		if exclMask != nil {
			segExcl = *exclMask
		}
		for id := range 256 {
			if visited[id] && uint8(id) != segSrc {
				segExcl[id] = true
			}
		}
		for fi := idx + 2; fi < stopsLen; fi++ {
			segExcl[stopsBuf[fi]] = true
		}

		segTM := transitModeFor(g.role[segSrc], g.role[segDst], allowRelayForDomestic)
		runHopDP(g, segSrc, segTM, allowStandby, lm, &segExcl, segMaxHops, &e.dpScratch)
		segPath, segCost, segOK := reconstructHopPath(&e.dpScratch, segSrc, segDst, segMaxHops)
		if !segOK {
			return nil, 0, false
		}
		combined = append(combined, segPath...)
		for _, hop := range segPath {
			visited[hop] = true
		}
		totalCost += segCost
		if segDst != b {
			totalCost += g.nodeQuota[segDst]
		}
	}
	return combined, totalCost, true
}

func (e *Engine) tryTierFastLocked(a, b uint8, via []uint8, exclSlice []uint8, exclMask *[256]bool, allowRelayOnFirstPass, allowStandby, enforceMaxLoss bool) ([]uint8, float64, bool) {
	p, c, ok := e.computeViaPathFastLocked(a, b, via, exclSlice, exclMask, allowRelayOnFirstPass, allowStandby, enforceMaxLoss)
	if !ok && !allowRelayOnFirstPass {
		p, c, ok = e.computeViaPathFastLocked(a, b, via, exclSlice, exclMask, true, allowStandby, enforceMaxLoss)
	}
	return p, c, ok
}

func (e *Engine) computePolicyPathFastLocked(a, b uint8, pp *PathPolicy, baseExcl []uint8, allowRelayOnFirstPass bool) (path []uint8, cost float64, usedStandby bool, relaxedLoss bool, compliant bool, ok bool) {
	var baseMask [256]bool
	var baseMaskPtr *[256]bool
	if len(baseExcl) > 0 {
		for _, id := range baseExcl {
			baseMask[id] = true
		}
		baseMaskPtr = &baseMask
	}

	var withAvoidSlice []uint8
	var withAvoidMask [256]bool
	var withAvoidMaskPtr *[256]bool
	if pp != nil && len(pp.Avoid) > 0 {
		withAvoidMask = baseMask
		withAvoidSlice = make([]uint8, 0, len(baseExcl)+len(pp.Avoid))
		withAvoidSlice = append(withAvoidSlice, baseExcl...)
		for _, id := range pp.Avoid {
			if !withAvoidMask[id] {
				withAvoidMask[id] = true
				withAvoidSlice = append(withAvoidSlice, id)
			}
		}
		withAvoidMaskPtr = &withAvoidMask
	} else {
		withAvoidSlice = baseExcl
		withAvoidMaskPtr = baseMaskPtr
	}

	tryCandidateSet := func(allowStandby, enforceMaxLoss bool) ([]uint8, float64, bool, bool) {
		if pp == nil {
			p, c, ok := e.tryTierFastLocked(a, b, nil, baseExcl, baseMaskPtr, allowRelayOnFirstPass, allowStandby, enforceMaxLoss)
			return p, c, true, ok
		}
		if pp.Mode == PathPolicyStrict {
			p, c, ok := e.tryTierFastLocked(a, b, pp.Via, withAvoidSlice, withAvoidMaskPtr, allowRelayOnFirstPass, allowStandby, enforceMaxLoss)
			return p, c, true, ok
		}
		if p, c, ok := e.tryTierFastLocked(a, b, pp.Via, withAvoidSlice, withAvoidMaskPtr, allowRelayOnFirstPass, allowStandby, enforceMaxLoss); ok {
			return p, c, true, true
		}
		if len(pp.Via) > 0 && len(pp.Avoid) > 0 {
			if p, c, ok := e.tryTierFastLocked(a, b, nil, withAvoidSlice, withAvoidMaskPtr, allowRelayOnFirstPass, allowStandby, enforceMaxLoss); ok {
				return p, c, false, true
			}
		}
		if p, c, ok := e.tryTierFastLocked(a, b, nil, baseExcl, baseMaskPtr, allowRelayOnFirstPass, allowStandby, enforceMaxLoss); ok {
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
			return p, c, e.pathUsesStandbyFastLocked(p), t.relaxedLoss, comp, true
		}
	}
	return nil, 0, false, false, false, false
}

func (e *Engine) pathUsesStandbyFastLocked(path []uint8) bool {
	if len(path) <= 1 {
		return false
	}
	for _, hop := range path[:len(path)-1] {
		if e.graph.standby[hop] {
			return true
		}
	}
	return false
}

func (e *Engine) pathUsesSuspectFastLocked(path []uint8) bool {
	if len(path) <= 1 || len(e.suspectNodes) == 0 {
		return false
	}
	for _, hop := range path[:len(path)-1] {
		if e.graph.suspect[hop] {
			return true
		}
	}
	return false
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
	e.lastComputeNow = now
	newEvents := e.recomputeLinkFamiliesLocked(now)
	e.buildGraphLocked(now)

	var exclBuf [wire.MaxHops]uint8
	var firstHopBuf [1]uint8
	var suspectExclBuf []uint8

	for i := range len(edgeIDs) {
		a := edgeIDs[i]
		e.dpPoolUsed = 0
		clear(e.dpCache)

		for j := i + 1; j < len(edgeIDs); j++ {
			b := edgeIDs[j]
			pk := pairKey{a, b}

			var pp *PathPolicy
			if p, exists := e.pathPolicies[pk]; exists {
				pp = &p
			}
			var cand []uint8
			var candCost float64
			var candStandby, candRelaxedLoss, candCompliant, ok bool
			if len(e.suspectNodes) > 0 {
				cand, candCost, candStandby, candRelaxedLoss, candCompliant, ok = e.computePolicyPathFastLocked(a, b, pp, e.suspectNodes, false)
			}
			if !ok {
				cand, candCost, candStandby, candRelaxedLoss, candCompliant, ok = e.computePolicyPathFastLocked(a, b, pp, nil, false)
			}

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
				curUsesStandby := e.pathUsesStandbyFastLocked(st.primary)
				curCompliant := e.pathSatisfiesPolicyLocked(st.primary, pp)
				curCost, curOK := e.evalPathFastLocked(a, b, st.primary, !candRelaxedLoss, curUsesStandby)
				if pp != nil && pp.Mode == PathPolicyStrict && !curCompliant {
					curOK = false
				}
				curUsesSuspect := e.pathUsesSuspectFastLocked(st.primary)
				candUsesSuspect := e.pathUsesSuspectFastLocked(cand)
				if !curOK {
					selected = cand
					switchReason = fmt.Sprintf("primary path failed, switched (cost=%.1f)", candCost)
				} else if curUsesSuspect && !candUsesSuspect {
					selected = cand
					switchReason = fmt.Sprintf("primary transit node suspected down, switched (cost=%.1f)", candCost)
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
				exclLen := 0
				for _, hop := range st.primary[:len(st.primary)-1] {
					if pp != nil && pp.Mode == PathPolicyStrict && slices.Contains(pp.Via, hop) {
						continue
					}
					exclBuf[exclLen] = hop
					exclLen++
				}
				if exclLen > 0 {
					activeExcl := exclBuf[:exclLen]
					computeBackup := func(excl []uint8) ([]uint8, float64, bool, bool) {
						if len(e.suspectNodes) > 0 {
							suspectExclBuf = append(suspectExclBuf[:0], excl...)
							for _, sid := range e.suspectNodes {
								if !slices.Contains(suspectExclBuf, sid) {
									suspectExclBuf = append(suspectExclBuf, sid)
								}
							}
							if bp, bc, bs, _, _, ok := e.computePolicyPathFastLocked(a, b, pp, suspectExclBuf, true); ok {
								return bp, bc, bs, true
							}
						}
						bp, bc, bs, _, _, ok := e.computePolicyPathFastLocked(a, b, pp, excl, true)
						return bp, bc, bs, ok
					}
					candBackup, candCost, candStandby, bok := computeBackup(activeExcl)
					if !bok && exclLen > 1 && (pp == nil || pp.Mode != PathPolicyStrict || !slices.Contains(pp.Via, st.primary[0])) {
						// Fall back to excluding only the first hop.
						firstHopBuf[0] = st.primary[0]
						activeExcl = firstHopBuf[:]
						candBackup, candCost, candStandby, bok = computeBackup(activeExcl)
					}
					backup = e.selectBackupWithHysteresisFastLocked(a, b, pp, activeExcl, st.backup, candBackup, candCost, candStandby, bok)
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

func (e *Engine) selectBackupWithHysteresisFastLocked(
	a, b uint8,
	pp *PathPolicy,
	activeExcluded []uint8,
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
		if slices.Contains(activeExcluded, hop) {
			return candBackup
		}
	}
	if pp != nil && pp.Mode == PathPolicyStrict && !e.pathSatisfiesPolicyLocked(oldBackup, pp) {
		return candBackup
	}
	oldStandby := e.pathUsesStandbyFastLocked(oldBackup)
	oldCost, oldOK := e.evalPathFastLocked(a, b, oldBackup, false, true)
	if !oldOK {
		return candBackup
	}
	if e.pathUsesSuspectFastLocked(oldBackup) && !e.pathUsesSuspectFastLocked(candBackup) {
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
