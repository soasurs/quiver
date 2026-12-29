package controller

import (
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json/v2"
	"maps"
	"net/netip"
	"slices"
	"strings"

	"github.com/soasurs/quiver/internal/control"
	"github.com/soasurs/quiver/internal/pce"
)

type canonicalPolicy struct {
	TailWeight       float64 `json:"tail_weight"`
	JitterWeight     float64 `json:"jitter_weight"`
	LossWeight       float64 `json:"loss_weight"`
	MaxLossPct       float64 `json:"max_loss_pct"`
	LoadWeight       float64 `json:"load_weight"`
	HysteresisRatio  float64 `json:"hysteresis_ratio"`
	DegradeConfirmNS int64   `json:"degrade_confirm_ns"`
	HoldDownNS       int64   `json:"hold_down_ns"`
}

type canonicalNode struct {
	NodeID        uint8        `json:"node_id"`
	Name          string       `json:"name"`
	Role          control.Role `json:"role"`
	Endpoint      string       `json:"endpoint,omitempty"`
	EndpointV6    string       `json:"endpoint_v6,omitempty"`
	Prefixes      []string     `json:"prefixes,omitempty"`
	QuotaPenalty  float64      `json:"quota_penalty"`
	MaxTransitBps uint64       `json:"max_transit_bps"`
	NoTransit     bool         `json:"no_transit"`
	Standby       bool         `json:"standby"`
	Drain         bool         `json:"drain"`
}

type canonicalLink struct {
	Dialer     uint8  `json:"dialer"`
	Listener   uint8  `json:"listener"`
	Endpoint   string `json:"endpoint,omitempty"`
	EndpointV6 string `json:"endpoint_v6,omitempty"`
}

type canonicalClusterConfig struct {
	Policy         canonicalPolicy  `json:"policy"`
	Nodes          []canonicalNode  `json:"nodes,omitempty"`
	AllowedLinks   []canonicalLink  `json:"allowed_links,omitempty"`
	PathPolicies   []pce.PathPolicy `json:"path_policies,omitempty"`
	RevokedSerials []string         `json:"revoked_serials,omitempty"`
}

func normalizePolicyForHash(policy pce.Policy) canonicalPolicy {
	def := pce.DefaultPolicy()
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
	return canonicalPolicy{
		TailWeight:       policy.TailWeight,
		JitterWeight:     policy.JitterWeight,
		LossWeight:       policy.LossWeight,
		MaxLossPct:       policy.MaxLossPct,
		LoadWeight:       policy.LoadWeight,
		HysteresisRatio:  policy.HysteresisRatio,
		DegradeConfirmNS: int64(policy.DegradeConfirm),
		HoldDownNS:       int64(policy.HoldDown),
	}
}

func normalizePrefixes(prefixes []string) []string {
	if len(prefixes) == 0 {
		return nil
	}
	out := make([]string, 0, len(prefixes))
	for _, raw := range prefixes {
		p := strings.TrimSpace(raw)
		if p == "" {
			continue
		}
		if parsed, err := netip.ParsePrefix(p); err == nil {
			p = parsed.Masked().String()
		}
		out = append(out, p)
	}
	if len(out) == 0 {
		return nil
	}
	slices.Sort(out)
	return slices.Compact(out)
}

func computeClusterConfigHash(
	policy pce.Policy,
	nodes []pce.NodeSpec,
	allowed []pce.LinkSpec,
	pathPolicies []pce.PathPolicy,
	revokedSerials []string,
) string {
	// Deduplicate nodes by NodeID (last-wins, matching UpsertNode/ReloadConfig).
	nodeByID := make(map[uint8]pce.NodeSpec, len(nodes))
	for _, n := range nodes {
		if n.NodeID >= 1 && n.NodeID <= 254 {
			nodeByID[n.NodeID] = n
		}
	}
	canonNodes := make([]canonicalNode, 0, len(nodeByID))
	for _, id := range slices.Sorted(maps.Keys(nodeByID)) {
		n := nodeByID[id]
		canonNodes = append(canonNodes, canonicalNode{
			NodeID:        n.NodeID,
			Name:          n.Name,
			Role:          n.Role,
			Endpoint:      n.Endpoint,
			EndpointV6:    n.EndpointV6,
			Prefixes:      normalizePrefixes(n.Prefixes),
			QuotaPenalty:  n.QuotaPenalty,
			MaxTransitBps: n.MaxTransitBps,
			NoTransit:     n.NoTransit,
			Standby:       n.Standby,
			Drain:         n.Drain,
		})
	}

	// Deduplicate allowed links by unordered pair (last-wins, matching SetAllowedLinks).
	type pair struct{ a, b uint8 }
	linkByPair := make(map[pair]pce.LinkSpec, len(allowed))
	for _, l := range allowed {
		if l.Dialer == 0 || l.Listener == 0 || l.Dialer == l.Listener {
			continue
		}
		pk := pair{min(l.Dialer, l.Listener), max(l.Dialer, l.Listener)}
		linkByPair[pk] = l
	}
	pairs := make([]pair, 0, len(linkByPair))
	for pk := range linkByPair {
		pairs = append(pairs, pk)
	}
	slices.SortFunc(pairs, func(x, y pair) int {
		if c := cmp.Compare(x.a, y.a); c != 0 {
			return c
		}
		return cmp.Compare(x.b, y.b)
	})
	canonLinks := make([]canonicalLink, 0, len(pairs))
	for _, pk := range pairs {
		l := linkByPair[pk]
		canonLinks = append(canonLinks, canonicalLink{
			Dialer:     l.Dialer,
			Listener:   l.Listener,
			Endpoint:   l.Endpoint,
			EndpointV6: l.EndpointV6,
		})
	}

	var canonPolicies []pce.PathPolicy
	if len(pathPolicies) > 0 {
		canonPolicies = slices.Clone(pathPolicies)
		slices.SortFunc(canonPolicies, func(x, y pce.PathPolicy) int {
			if c := cmp.Compare(x.SrcNode, y.SrcNode); c != 0 {
				return c
			}
			return cmp.Compare(x.DstNode, y.DstNode)
		})
	}

	var canonRevoked []string
	if len(revokedSerials) > 0 {
		canonRevoked = slices.Clone(revokedSerials)
		slices.Sort(canonRevoked)
		canonRevoked = slices.Compact(canonRevoked)
	}

	payload := canonicalClusterConfig{
		Policy:         normalizePolicyForHash(policy),
		Nodes:          canonNodes,
		AllowedLinks:   canonLinks,
		PathPolicies:   canonPolicies,
		RevokedSerials: canonRevoked,
	}
	b, err := json.Marshal(payload)
	if err != nil {
		return ""
	}
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func shortConfigHash(h string) string {
	if len(h) > 12 {
		return h[:12]
	}
	return h
}
