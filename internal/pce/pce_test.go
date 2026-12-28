package pce

import (
	"encoding/json/v2"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/soasurs/quiver/internal/control"
	"github.com/soasurs/quiver/internal/wire"
)

func buildSevenNodeEngine() *Engine {
	e := NewEngine(DefaultPolicy())
	e.UpsertNode(NodeSpec{NodeID: 1, Name: "edge-a1", Role: control.RoleOversea, Endpoint: "203.0.113.11:9444", Prefixes: []string{"10.200.1.0/24"}})
	e.UpsertNode(NodeSpec{NodeID: 2, Name: "edge-a2", Role: control.RoleOversea, Endpoint: "203.0.113.12:9444", Prefixes: []string{"10.200.2.0/24"}, MaxTransitBps: 30_000_000})
	e.UpsertNode(NodeSpec{NodeID: 3, Name: "edge-a3", Role: control.RoleOversea, Endpoint: "203.0.113.13:9444", Prefixes: []string{"10.200.3.0/24"}})
	e.UpsertNode(NodeSpec{NodeID: 11, Name: "edge-b1", Role: control.RoleDomestic, Prefixes: []string{"10.200.11.0/24"}})
	e.UpsertNode(NodeSpec{NodeID: 12, Name: "edge-b2", Role: control.RoleDomestic, Prefixes: []string{"10.200.12.0/24"}, NoTransit: true})
	e.UpsertNode(NodeSpec{NodeID: 101, Name: "relay-1", Role: control.RoleRelay, Endpoint: "198.51.100.101:9444"})
	e.UpsertNode(NodeSpec{NodeID: 102, Name: "relay-2", Role: control.RoleRelay, Endpoint: "198.51.100.102:9444", QuotaPenalty: 500})

	// Explicit asymmetric dial directions: relays dial overseas; domestic dials relays & LAN peer.
	e.SetAllowedLinks([]LinkSpec{
		{Dialer: 1, Listener: 2},
		{Dialer: 1, Listener: 3},
		{Dialer: 2, Listener: 3},
		{Dialer: 11, Listener: 12, Endpoint: "10.10.0.12:9444"},
		{Dialer: 11, Listener: 101},
		{Dialer: 12, Listener: 101},
		{Dialer: 11, Listener: 102},
		{Dialer: 12, Listener: 102},
		{Dialer: 101, Listener: 1},
		{Dialer: 101, Listener: 2},
		{Dialer: 101, Listener: 3},
		{Dialer: 102, Listener: 1},
		{Dialer: 102, Listener: 2},
		{Dialer: 102, Listener: 3},
	})

	setBidirectional := func(u, v uint8, up bool, rtt, loss float64) {
		e.UpdateLinkReport(u, []control.LinkMetrics{{PeerID: v, Up: up, RTTP50Ms: rtt, LossPct: loss}})
		e.UpdateLinkReport(v, []control.LinkMetrics{{PeerID: u, Up: up, RTTP50Ms: rtt, LossPct: loss}})
	}
	setBidirectional(101, 11, true, 4.6, 0)
	setBidirectional(101, 12, true, 4.8, 0)
	setBidirectional(101, 1, true, 2.7, 0)
	setBidirectional(101, 2, true, 39.0, 0)
	setBidirectional(101, 3, true, 158.0, 0)

	setBidirectional(102, 11, true, 2.0, 0)
	setBidirectional(102, 12, true, 2.2, 0)
	setBidirectional(102, 1, true, 4.0, 0)
	setBidirectional(102, 2, true, 42.0, 0)
	setBidirectional(102, 3, true, 160.0, 0)

	setBidirectional(1, 2, true, 45.8, 0)
	setBidirectional(1, 3, true, 160.0, 0)
	setBidirectional(2, 3, true, 175.0, 0)
	setBidirectional(11, 12, true, 1.0, 0)
	return e
}

func findEntry(entries []control.FibEntry, prefix string) (control.FibEntry, bool) {
	for _, e := range entries {
		if e.Prefix == prefix {
			return e, true
		}
	}
	return control.FibEntry{}, false
}

func TestSevenNodeTopologyAndFailover(t *testing.T) {
	e := buildSevenNodeEngine()
	now := time.Unix(1000, 0)

	// Verify explicit dial directions:
	// - edge-a1(1) must NEVER dial relays 101/102
	for _, p := range e.PeersFor(1) {
		if (p.NodeID == 101 || p.NodeID == 102) && p.Dial {
			t.Fatalf("oversea node 1 must not dial relay %d: %+v", p.NodeID, p)
		}
	}
	// - relay-1(101) actively dials 1/2/3 and stays passive for domestic 11/12
	for _, p := range e.PeersFor(101) {
		switch p.NodeID {
		case 1, 2, 3:
			if !p.Dial || p.Endpoint == "" {
				t.Fatalf("relay 101 must dial oversea %d: %+v", p.NodeID, p)
			}
		case 11, 12:
			if p.Dial {
				t.Fatalf("relay 101 must stay passive for domestic %d: %+v", p.NodeID, p)
			}
		}
	}
	// - edge-b1(11) dials edge-b2(12) using its LAN override endpoint
	for _, p := range e.PeersFor(11) {
		if p.NodeID == 12 && (!p.Dial || p.Endpoint != "10.10.0.12:9444") {
			t.Fatalf("edge-b1 must dial edge-b2 via LAN override: %+v", p)
		}
	}

	fibs, _ := e.ComputeAll(now)

	// 1. Healthy: edge-b1 -> edge-a1/a2/a3 all use relay-1(101), backup uses relay-2(102).
	for _, tc := range []struct {
		dst    string
		expect []uint8
		backup []uint8
	}{
		{"10.200.1.0/24", []uint8{101, 1}, []uint8{102, 1}},
		{"10.200.2.0/24", []uint8{101, 2}, []uint8{102, 2}},
		{"10.200.3.0/24", []uint8{101, 3}, []uint8{102, 3}},
	} {
		fe, ok := findEntry(fibs[11], tc.dst)
		if !ok || !slices.Equal(fe.PrimaryPath, tc.expect) || !slices.Equal(fe.BackupPath, tc.backup) {
			t.Fatalf("healthy 11->%s: got primary=%v backup=%v ok=%v", tc.dst, fe.PrimaryPath, fe.BackupPath, ok)
		}
	}

	// Overseas direct 1-hop.
	if fe, ok := findEntry(fibs[1], "10.200.2.0/24"); !ok || !slices.Equal(fe.PrimaryPath, []uint8{2}) {
		t.Fatalf("expected direct 1->2, got %+v", fe)
	}

	// 2. Unidirectional relay-1(101)->edge-a2(2) down: OR-logic fails over edge-b1->edge-a2 via edge-a1(1)
	//    to protect quota-penalized relay-2(102), and reverse edge-a2->edge-b1 is exact mirror.
	e.UpdateLinkReport(101, []control.LinkMetrics{{PeerID: 2, Up: false}})
	now = now.Add(5 * time.Second)
	fibs, _ = e.ComputeAll(now)

	fe, ok := findEntry(fibs[11], "10.200.2.0/24")
	if !ok || !slices.Equal(fe.PrimaryPath, []uint8{101, 1, 2}) {
		t.Fatalf("expected 11->2 via [101 1 2], got %v", fe.PrimaryPath)
	}
	rev, ok := findEntry(fibs[2], "10.200.11.0/24")
	if !ok || !slices.Equal(rev.PrimaryPath, []uint8{1, 101, 11}) {
		t.Fatalf("expected symmetric reverse 2->11 via [1 101 11], got %v", rev.PrimaryPath)
	}

	// 3. Drain relay-1(101): all domestic->oversea shift immediately to relay-2(102).
	e.SetDrain(101, true, "maintenance", now)
	fibs, _ = e.ComputeAll(now)
	for _, dst := range []string{"10.200.1.0/24", "10.200.2.0/24", "10.200.3.0/24"} {
		fe, ok := findEntry(fibs[11], dst)
		if !ok || len(fe.PrimaryPath) == 0 || fe.PrimaryPath[0] != 102 {
			t.Fatalf("after draining 101, expected 11->%s via 102, got %v", dst, fe.PrimaryPath)
		}
	}

	// 4. Overseas edge-a1(1)<->edge-a2(2) down: must detour via edge-a3(3), NEVER via relay 101/102 or domestic 11.
	e.SetDrain(101, false, "back", now)
	e.UpdateLinkReport(1, []control.LinkMetrics{{PeerID: 2, Up: false}})
	e.UpdateLinkReport(2, []control.LinkMetrics{{PeerID: 1, Up: false}})
	fibs, _ = e.ComputeAll(now)
	fe, ok = findEntry(fibs[1], "10.200.2.0/24")
	if !ok || !slices.Equal(fe.PrimaryPath, []uint8{3, 2}) {
		t.Fatalf("expected oversea detour 1->2 via [3 2], got %v", fe.PrimaryPath)
	}
}

func TestHysteresisAndHoldDown(t *testing.T) {
	e := NewEngine(Policy{
		LossWeight:      50,
		MaxLossPct:      10,
		HysteresisRatio: 0.30,
		DegradeConfirm:  30 * time.Second,
		HoldDown:        60 * time.Second,
	})
	e.UpsertNode(NodeSpec{NodeID: 1, Name: "a", Role: control.RoleDomestic, Prefixes: []string{"10.0.1.0/24"}})
	e.UpsertNode(NodeSpec{NodeID: 2, Name: "b", Role: control.RoleOversea, Prefixes: []string{"10.0.2.0/24"}})
	e.UpsertNode(NodeSpec{NodeID: 10, Name: "r1", Role: control.RoleRelay})
	e.UpsertNode(NodeSpec{NodeID: 20, Name: "r2", Role: control.RoleRelay})
	e.SetAllowedLinks([]LinkSpec{
		{Dialer: 1, Listener: 10},
		{Dialer: 10, Listener: 2},
		{Dialer: 1, Listener: 20},
		{Dialer: 20, Listener: 2},
	})

	set := func(u, v uint8, rtt float64) {
		e.UpdateLinkReport(u, []control.LinkMetrics{{PeerID: v, Up: true, RTTP50Ms: rtt}})
		e.UpdateLinkReport(v, []control.LinkMetrics{{PeerID: u, Up: true, RTTP50Ms: rtt}})
	}
	set(1, 10, 5)
	set(10, 2, 5) // cost 10
	set(1, 20, 10)
	set(20, 2, 10) // cost 20

	t0 := time.Unix(2000, 0)
	fibs, _ := e.ComputeAll(t0)
	if fe, _ := findEntry(fibs[1], "10.0.2.0/24"); !slices.Equal(fe.PrimaryPath, []uint8{10, 2}) {
		t.Fatalf("expected initial [10 2], got %v", fe.PrimaryPath)
	}

	// Degrade r1 severely (cost 10 -> 100), but still inside hold-down (t0+10s).
	set(1, 10, 50)
	set(10, 2, 50)
	fibs, _ = e.ComputeAll(t0.Add(10 * time.Second))
	if fe, _ := findEntry(fibs[1], "10.0.2.0/24"); !slices.Equal(fe.PrimaryPath, []uint8{10, 2}) {
		t.Fatalf("hold-down should keep [10 2], got %v", fe.PrimaryPath)
	}

	// After hold-down (t0+61s), starts DegradeConfirm timer (must NOT switch yet).
	fibs, _ = e.ComputeAll(t0.Add(61 * time.Second))
	if fe, _ := findEntry(fibs[1], "10.0.2.0/24"); !slices.Equal(fe.PrimaryPath, []uint8{10, 2}) {
		t.Fatalf("DegradeConfirm should keep [10 2] initially, got %v", fe.PrimaryPath)
	}

	// Sustained 30s later (t0+92s) -> switches to [20 2].
	fibs, evs := e.ComputeAll(t0.Add(92 * time.Second))
	if fe, _ := findEntry(fibs[1], "10.0.2.0/24"); !slices.Equal(fe.PrimaryPath, []uint8{20, 2}) {
		t.Fatalf("expected switch to [20 2], got %v", fe.PrimaryPath)
	}
	if len(evs) != 1 {
		t.Fatalf("expected 1 switch event, got %d", len(evs))
	}
}

func TestStandbyNodeStrictBackup(t *testing.T) {
	e := NewEngine(DefaultPolicy())
	e.UpsertNode(NodeSpec{NodeID: 1, Name: "edge-a1", Role: control.RoleOversea, Endpoint: "203.0.113.11:9444", Prefixes: []string{"10.200.1.0/24"}})
	e.UpsertNode(NodeSpec{NodeID: 2, Name: "edge-a2", Role: control.RoleOversea, Endpoint: "203.0.113.12:9444", Prefixes: []string{"10.200.2.0/24"}})
	e.UpsertNode(NodeSpec{NodeID: 3, Name: "edge-a3", Role: control.RoleOversea, Endpoint: "203.0.113.13:9444", Prefixes: []string{"10.200.3.0/24"}})
	e.UpsertNode(NodeSpec{NodeID: 11, Name: "edge-b1", Role: control.RoleDomestic, Prefixes: []string{"10.200.11.0/24"}})
	e.UpsertNode(NodeSpec{NodeID: 101, Name: "relay-1", Role: control.RoleRelay, Endpoint: "198.51.100.101:9444"})
	// Standby: true with QuotaPenalty: 0 proves standby enforcement does not rely on cost penalties.
	e.UpsertNode(NodeSpec{NodeID: 102, Name: "relay-2", Role: control.RoleRelay, Endpoint: "198.51.100.102:9444", Standby: true})

	e.SetAllowedLinks([]LinkSpec{
		{Dialer: 1, Listener: 2},
		{Dialer: 1, Listener: 3},
		{Dialer: 2, Listener: 3},
		{Dialer: 11, Listener: 101},
		{Dialer: 11, Listener: 102},
		{Dialer: 101, Listener: 1},
		{Dialer: 101, Listener: 2},
		{Dialer: 101, Listener: 3},
		{Dialer: 102, Listener: 1},
		{Dialer: 102, Listener: 2},
		{Dialer: 102, Listener: 3},
	})

	set := func(u, v uint8, up bool, rtt, loss float64) {
		e.UpdateLinkReport(u, []control.LinkMetrics{{PeerID: v, Up: up, RTTP50Ms: rtt, LossPct: loss}})
		e.UpdateLinkReport(v, []control.LinkMetrics{{PeerID: u, Up: up, RTTP50Ms: rtt, LossPct: loss}})
	}
	set(11, 101, true, 5.0, 0)
	set(101, 1, true, 3.0, 0)
	set(101, 2, true, 40.0, 0)
	set(101, 3, true, 160.0, 0)
	// Make standby numerically faster than primary to ensure strict standby priority wins over RTT.
	set(11, 102, true, 1.0, 0)
	set(102, 1, true, 1.0, 0)
	set(102, 2, true, 10.0, 0)
	set(102, 3, true, 100.0, 0)
	set(1, 2, true, 70.0, 0)
	set(1, 3, true, 160.0, 0)
	set(2, 3, true, 175.0, 0)

	now := time.Unix(3000, 0)
	fibs, _ := e.ComputeAll(now)

	// 1. Healthy: primary via 101, backup via 102.
	for _, tc := range []struct {
		dst    string
		expect []uint8
		backup []uint8
	}{
		{"10.200.1.0/24", []uint8{101, 1}, []uint8{102, 1}},
		{"10.200.2.0/24", []uint8{101, 2}, []uint8{102, 2}},
		{"10.200.3.0/24", []uint8{101, 3}, []uint8{102, 3}},
	} {
		fe, ok := findEntry(fibs[11], tc.dst)
		if !ok || !slices.Equal(fe.PrimaryPath, tc.expect) || !slices.Equal(fe.BackupPath, tc.backup) {
			t.Fatalf("healthy 11->%s: got primary=%v backup=%v ok=%v", tc.dst, fe.PrimaryPath, fe.BackupPath, ok)
		}
	}

	// 2. relay-1(101)<->edge-a2(2) down: detour via [101, 1, 2], never 102.
	set(101, 2, false, 0, 0)
	now = now.Add(5 * time.Second)
	fibs, _ = e.ComputeAll(now)
	if fe, ok := findEntry(fibs[11], "10.200.2.0/24"); !ok || !slices.Equal(fe.PrimaryPath, []uint8{101, 1, 2}) {
		t.Fatalf("expected detour [101 1 2] when 101<->2 down, got %v", fe.PrimaryPath)
	}

	// Restore 101<->2 and let hold-down expire for a clean check of step 3.
	set(101, 2, true, 40.0, 0)
	now = now.Add(65 * time.Second)
	fibs, _ = e.ComputeAll(now)
	now = now.Add(35 * time.Second)
	fibs, _ = e.ComputeAll(now)
	if fe, _ := findEntry(fibs[11], "10.200.2.0/24"); !slices.Equal(fe.PrimaryPath, []uint8{101, 2}) {
		t.Fatalf("expected restored [101 2], got %v", fe.PrimaryPath)
	}

	// 3. edge-b1(11)<->relay-1(101) has 25% loss (> MaxLossPct=10%) while Up: MUST stay on 101, never spill onto 102.
	set(11, 101, true, 5.0, 25.0)
	now = now.Add(120 * time.Second)
	fibs, _ = e.ComputeAll(now)
	for _, tc := range []struct {
		dst    string
		expect []uint8
	}{
		{"10.200.1.0/24", []uint8{101, 1}},
		{"10.200.2.0/24", []uint8{101, 2}},
		{"10.200.3.0/24", []uint8{101, 3}},
	} {
		fe, ok := findEntry(fibs[11], tc.dst)
		if !ok || !slices.Equal(fe.PrimaryPath, tc.expect) {
			t.Fatalf("high loss on 11<->101 must stay on %v, got %v", tc.expect, fe.PrimaryPath)
		}
	}

	// 4. relay-1(101) goes down (11<->101 Up:false): IMMEDIATELY switches all 11->1/2/3 to [102, dst].
	set(11, 101, false, 0, 100.0)
	now = now.Add(1 * time.Second)
	fibs, _ = e.ComputeAll(now)
	for _, tc := range []struct {
		dst    string
		expect []uint8
	}{
		{"10.200.1.0/24", []uint8{102, 1}},
		{"10.200.2.0/24", []uint8{102, 2}},
		{"10.200.3.0/24", []uint8{102, 3}},
	} {
		fe, ok := findEntry(fibs[11], tc.dst)
		if !ok || !slices.Equal(fe.PrimaryPath, tc.expect) {
			t.Fatalf("when 101 down, expected %v, got %v", tc.expect, fe.PrimaryPath)
		}
	}

	// 5. relay-1(101) recovers: stays on 102 during HoldDown, then switches cleanly back after HoldDown + DegradeConfirm.
	set(11, 101, true, 5.0, 0)
	now = now.Add(10 * time.Second)
	fibs, _ = e.ComputeAll(now)
	if fe, _ := findEntry(fibs[11], "10.200.1.0/24"); !slices.Equal(fe.PrimaryPath, []uint8{102, 1}) {
		t.Fatalf("during hold-down after recovery, expected [102 1], got %v", fe.PrimaryPath)
	}

	// After hold-down expires (60s total since failover at t0), starts DegradeConfirm timer.
	now = now.Add(51 * time.Second)
	fibs, _ = e.ComputeAll(now)
	if fe, _ := findEntry(fibs[11], "10.200.1.0/24"); !slices.Equal(fe.PrimaryPath, []uint8{102, 1}) {
		t.Fatalf("during degrade-confirm after recovery, expected [102 1], got %v", fe.PrimaryPath)
	}

	// After DegradeConfirm (30s) expires, switches back to 101 even though 102 has lower RTT.
	now = now.Add(31 * time.Second)
	fibs, evs := e.ComputeAll(now)
	for _, tc := range []struct {
		dst    string
		expect []uint8
	}{
		{"10.200.1.0/24", []uint8{101, 1}},
		{"10.200.2.0/24", []uint8{101, 2}},
		{"10.200.3.0/24", []uint8{101, 3}},
	} {
		fe, ok := findEntry(fibs[11], tc.dst)
		if !ok || !slices.Equal(fe.PrimaryPath, tc.expect) {
			t.Fatalf("after recovery confirmation, expected %v, got %v", tc.expect, fe.PrimaryPath)
		}
	}
	if len(evs) != 3 {
		t.Fatalf("expected 3 recovery events, got %d", len(evs))
	}
}

func TestPathPolicyWaypointAndAvoid(t *testing.T) {
	// 1. JSON v2 round-trip must encode/decode []uint8 as integer arrays, not base64.
	raw := `{"src_node":11,"dst_node":3,"via":[101,1],"avoid":[2],"mode":"strict"}`
	var pp PathPolicy
	if err := json.Unmarshal([]byte(raw), &pp); err != nil {
		t.Fatalf("json.Unmarshal PathPolicy: %v", err)
	}
	if !slices.Equal(pp.Via, []uint8{101, 1}) || !slices.Equal(pp.Avoid, []uint8{2}) || pp.Mode != PathPolicyStrict {
		t.Fatalf("unexpected decoded policy: %+v", pp)
	}
	enc, err := json.Marshal(pp)
	if err != nil {
		t.Fatalf("json.Marshal PathPolicy: %v", err)
	}
	if !strings.Contains(string(enc), `"via":[101,1]`) || !strings.Contains(string(enc), `"avoid":[2]`) {
		t.Fatalf("expected JSON integer arrays, got %s", enc)
	}

	buildGraph := func() *Engine {
		e := NewEngine(DefaultPolicy())
		e.UpsertNode(NodeSpec{NodeID: 1, Name: "edge-a1", Role: control.RoleOversea, Endpoint: "203.0.113.11:9444", Prefixes: []string{"10.200.1.0/24"}})
		e.UpsertNode(NodeSpec{NodeID: 2, Name: "edge-a2", Role: control.RoleOversea, Endpoint: "203.0.113.12:9444", Prefixes: []string{"10.200.2.0/24"}})
		e.UpsertNode(NodeSpec{NodeID: 3, Name: "edge-a3", Role: control.RoleOversea, Endpoint: "203.0.113.13:9444", Prefixes: []string{"10.200.3.0/24"}})
		e.UpsertNode(NodeSpec{NodeID: 11, Name: "edge-b1", Role: control.RoleDomestic, Prefixes: []string{"10.200.11.0/24"}})
		e.UpsertNode(NodeSpec{NodeID: 101, Name: "relay-1", Role: control.RoleRelay, Endpoint: "198.51.100.101:9444"})
		e.UpsertNode(NodeSpec{NodeID: 102, Name: "relay-2", Role: control.RoleRelay, Endpoint: "198.51.100.102:9444", Standby: true})

		e.SetAllowedLinks([]LinkSpec{
			{Dialer: 1, Listener: 2},
			{Dialer: 1, Listener: 3},
			{Dialer: 2, Listener: 3},
			{Dialer: 11, Listener: 101},
			{Dialer: 11, Listener: 102},
			{Dialer: 101, Listener: 1},
			{Dialer: 101, Listener: 2},
			{Dialer: 101, Listener: 3},
			{Dialer: 102, Listener: 1},
			{Dialer: 102, Listener: 2},
			{Dialer: 102, Listener: 3},
		})
		set := func(u, v uint8, up bool, rtt float64) {
			e.UpdateLinkReport(u, []control.LinkMetrics{{PeerID: v, Up: up, RTTP50Ms: rtt}})
			e.UpdateLinkReport(v, []control.LinkMetrics{{PeerID: u, Up: up, RTTP50Ms: rtt}})
		}
		set(11, 101, true, 5)
		set(11, 102, true, 5)
		set(101, 1, true, 3)
		set(101, 2, true, 40)
		set(101, 3, true, 150) // cheaper direct relay->a3 than via a1 (3+180=183)
		set(102, 1, true, 3)
		set(102, 2, true, 40)
		set(102, 3, true, 150)
		set(1, 2, true, 45)
		set(1, 3, true, 180)
		set(2, 3, true, 160)
		return e
	}

	// 2 & 3. Prefer waypoint with reverse input (src=11 > dst=3 -> normalized to 3->11 with reversed Via).
	{
		e := buildGraph()
		if err := e.SetPathPolicies([]PathPolicy{
			{SrcNode: 11, DstNode: 3, Via: []uint8{1}, Mode: PathPolicyPrefer},
		}); err != nil {
			t.Fatalf("SetPathPolicies: %v", err)
		}
		snap := e.SnapshotPathPolicies()
		if len(snap) != 1 || snap[0].SrcNode != 3 || snap[0].DstNode != 11 || !slices.Equal(snap[0].Via, []uint8{1}) {
			t.Fatalf("unexpected normalized policy: %+v", snap)
		}

		now := time.Unix(4000, 0)
		fibs, _ := e.ComputeAll(now)
		fe, ok := findEntry(fibs[11], "10.200.3.0/24")
		if !ok || !slices.Equal(fe.PrimaryPath, []uint8{101, 1, 3}) {
			t.Fatalf("prefer waypoint healthy 11->3: got %v ok=%v, want [101 1 3]", fe.PrimaryPath, ok)
		}
		rev, ok := findEntry(fibs[3], "10.200.11.0/24")
		if !ok || !slices.Equal(rev.PrimaryPath, []uint8{1, 101, 11}) {
			t.Fatalf("prefer waypoint symmetric 3->11: got %v ok=%v, want [1 101 11]", rev.PrimaryPath, ok)
		}

		// Waypoint edge-a1 (1) fails -> prefer mode falls back to [101, 3] without touching standby 102.
		e.UpdateLinkReport(101, []control.LinkMetrics{{PeerID: 1, Up: false}})
		e.UpdateLinkReport(102, []control.LinkMetrics{{PeerID: 1, Up: false}})
		e.UpdateLinkReport(1, []control.LinkMetrics{{PeerID: 3, Up: false}})
		e.UpdateLinkReport(3, []control.LinkMetrics{{PeerID: 1, Up: false}})
		now = now.Add(5 * time.Second)
		fibs, _ = e.ComputeAll(now)
		if fe, ok := findEntry(fibs[11], "10.200.3.0/24"); !ok || !slices.Equal(fe.PrimaryPath, []uint8{101, 3}) {
			t.Fatalf("prefer fallback when waypoint down: got %v ok=%v, want [101 3]", fe.PrimaryPath, ok)
		}

		// Waypoint recovers -> stays on [101, 3] during HoldDown/DegradeConfirm, then switches back to [101, 1, 3].
		e.UpdateLinkReport(101, []control.LinkMetrics{{PeerID: 1, Up: true, RTTP50Ms: 3}})
		e.UpdateLinkReport(102, []control.LinkMetrics{{PeerID: 1, Up: true, RTTP50Ms: 3}})
		e.UpdateLinkReport(1, []control.LinkMetrics{{PeerID: 3, Up: true, RTTP50Ms: 180}})
		e.UpdateLinkReport(3, []control.LinkMetrics{{PeerID: 1, Up: true, RTTP50Ms: 180}})
		now = now.Add(61 * time.Second)
		fibs, _ = e.ComputeAll(now)
		if fe, _ := findEntry(fibs[11], "10.200.3.0/24"); !slices.Equal(fe.PrimaryPath, []uint8{101, 3}) {
			t.Fatalf("expected hold/confirm before returning to waypoint, got %v", fe.PrimaryPath)
		}
		now = now.Add(31 * time.Second)
		fibs, _ = e.ComputeAll(now)
		if fe, _ := findEntry(fibs[11], "10.200.3.0/24"); !slices.Equal(fe.PrimaryPath, []uint8{101, 1, 3}) {
			t.Fatalf("expected recovery back to waypoint [101 1 3], got %v", fe.PrimaryPath)
		}
	}

	// 4. Strict waypoint: backup stays policy-compliant, standby used if needed, drop if waypoint down.
	{
		e := buildGraph()
		if err := e.SetPathPolicies([]PathPolicy{
			{SrcNode: 11, DstNode: 3, Via: []uint8{1}, Mode: PathPolicyStrict},
		}); err != nil {
			t.Fatalf("SetPathPolicies: %v", err)
		}
		now := time.Unix(5000, 0)
		fibs, _ := e.ComputeAll(now)
		fe, ok := findEntry(fibs[11], "10.200.3.0/24")
		if !ok || !slices.Equal(fe.PrimaryPath, []uint8{101, 1, 3}) || !slices.Equal(fe.BackupPath, []uint8{102, 1, 3}) {
			t.Fatalf("strict healthy 11->3: got primary=%v backup=%v ok=%v", fe.PrimaryPath, fe.BackupPath, ok)
		}

		// Break 101<->1 while 101<->2 and 2<->1 are up: strict stays off standby using 4-hop [101, 2, 1, 3].
		e.UpdateLinkReport(101, []control.LinkMetrics{{PeerID: 1, Up: false}})
		e.UpdateLinkReport(1, []control.LinkMetrics{{PeerID: 101, Up: false}})
		now = now.Add(5 * time.Second)
		fibs, _ = e.ComputeAll(now)
		if fe, ok := findEntry(fibs[11], "10.200.3.0/24"); !ok || !slices.Equal(fe.PrimaryPath, []uint8{101, 2, 1, 3}) {
			t.Fatalf("strict 101<->1 down must keep non-standby compliant [101 2 1 3], got %v ok=%v", fe.PrimaryPath, ok)
		}

		// Also break 101<->2 so no non-standby compliant path exists: strict MUST move to standby [102, 1, 3], NOT [101, 3].
		e.UpdateLinkReport(101, []control.LinkMetrics{{PeerID: 2, Up: false}})
		e.UpdateLinkReport(2, []control.LinkMetrics{{PeerID: 101, Up: false}})
		now = now.Add(5 * time.Second)
		fibs, _ = e.ComputeAll(now)
		if fe, ok := findEntry(fibs[11], "10.200.3.0/24"); !ok || !slices.Equal(fe.PrimaryPath, []uint8{102, 1, 3}) {
			t.Fatalf("strict with no non-standby path via 1 must use standby [102 1 3], got %v ok=%v", fe.PrimaryPath, ok)
		}

		// Isolate waypoint 1 from 3 (break both 1<->3 and 1<->2): strict MUST drop route (Invalidation Drop).
		e.UpdateLinkReport(1, []control.LinkMetrics{{PeerID: 3, Up: false}, {PeerID: 2, Up: false}})
		e.UpdateLinkReport(3, []control.LinkMetrics{{PeerID: 1, Up: false}})
		e.UpdateLinkReport(2, []control.LinkMetrics{{PeerID: 1, Up: false}})
		now = now.Add(5 * time.Second)
		fibs, _ = e.ComputeAll(now)
		if _, ok := findEntry(fibs[11], "10.200.3.0/24"); ok {
			t.Fatalf("strict waypoint unreachable must drop route 11->3")
		}
	}

	// 5. Avoid: strict drops when only avoided detour remains; prefer falls back to avoided detour.
	{
		e := buildGraph()
		if err := e.SetPathPolicies([]PathPolicy{
			{SrcNode: 1, DstNode: 3, Avoid: []uint8{2}, Mode: PathPolicyStrict},
		}); err != nil {
			t.Fatalf("SetPathPolicies strict avoid: %v", err)
		}
		e.UpdateLinkReport(1, []control.LinkMetrics{{PeerID: 3, Up: false}})
		e.UpdateLinkReport(3, []control.LinkMetrics{{PeerID: 1, Up: false}})
		now := time.Unix(6000, 0)
		fibs, _ := e.ComputeAll(now)
		if _, ok := findEntry(fibs[1], "10.200.3.0/24"); ok {
			t.Fatalf("strict avoid [2] must drop 1->3 when only [2 3] remains")
		}

		if err := e.SetPathPolicies([]PathPolicy{
			{SrcNode: 1, DstNode: 3, Avoid: []uint8{2}, Mode: PathPolicyPrefer},
		}); err != nil {
			t.Fatalf("SetPathPolicies prefer avoid: %v", err)
		}
		fibs, _ = e.ComputeAll(now.Add(1 * time.Second))
		if fe, ok := findEntry(fibs[1], "10.200.3.0/24"); !ok || !slices.Equal(fe.PrimaryPath, []uint8{2, 3}) {
			t.Fatalf("prefer avoid [2] should fall back to [2 3], got %v ok=%v", fe.PrimaryPath, ok)
		}
	}

	// 6. Validation errors.
	{
		e := buildGraph()
		invalidCases := []struct {
			name string
			pp   []PathPolicy
		}{
			{"too many waypoints", []PathPolicy{{SrcNode: 11, DstNode: 3, Via: []uint8{101, 1, 2, 102}}}},
			{"via overlaps avoid", []PathPolicy{{SrcNode: 11, DstNode: 3, Via: []uint8{1}, Avoid: []uint8{1}}}},
			{"src in via", []PathPolicy{{SrcNode: 11, DstNode: 3, Via: []uint8{11}}}},
			{"duplicate pair", []PathPolicy{{SrcNode: 11, DstNode: 3, Via: []uint8{1}}, {SrcNode: 3, DstNode: 11, Avoid: []uint8{2}}}},
			{"invalid mode", []PathPolicy{{SrcNode: 11, DstNode: 3, Mode: "bogus"}}},
		}
		for _, tc := range invalidCases {
			if err := e.SetPathPolicies(tc.pp); err == nil {
				t.Fatalf("expected validation error for %s", tc.name)
			}
		}
	}

	// 7. MaxHops bound: 5-node linear chain (4 hops allowed, 5th hop rejected).
	{
		e := NewEngine(DefaultPolicy())
		for i := uint8(1); i <= 6; i++ {
			e.UpsertNode(NodeSpec{NodeID: i, Name: "n", Role: control.RoleOversea, Prefixes: []string{"10.200." + string('0'+i) + ".0/24"}})
		}
		e.SetAllowedLinks([]LinkSpec{
			{Dialer: 1, Listener: 2},
			{Dialer: 2, Listener: 3},
			{Dialer: 3, Listener: 4},
			{Dialer: 4, Listener: 5},
			{Dialer: 5, Listener: 6},
		})
		for i := uint8(1); i < 6; i++ {
			e.UpdateLinkReport(i, []control.LinkMetrics{{PeerID: i + 1, Up: true, RTTP50Ms: 5}})
			e.UpdateLinkReport(i+1, []control.LinkMetrics{{PeerID: i, Up: true, RTTP50Ms: 5}})
		}
		fibs, _ := e.ComputeAll(time.Unix(7000, 0))
		if fe, ok := findEntry(fibs[1], "10.200.5.0/24"); !ok || len(fe.PrimaryPath) != wire.MaxHops {
			t.Fatalf("expected 4-hop path 1->5, got %v ok=%v", fe.PrimaryPath, ok)
		}
		if _, ok := findEntry(fibs[1], "10.200.6.0/24"); ok {
			t.Fatalf("expected 5-hop path 1->6 to be rejected by MaxHops=%d", wire.MaxHops)
		}
	}
}

func TestBackupPathHysteresis(t *testing.T) {
	e := NewEngine(DefaultPolicy())
	e.UpsertNode(NodeSpec{NodeID: 1, Name: "a", Role: control.RoleDomestic, Prefixes: []string{"10.200.1.0/24"}})
	e.UpsertNode(NodeSpec{NodeID: 2, Name: "b", Role: control.RoleOversea, Prefixes: []string{"10.200.2.0/24"}})
	e.UpsertNode(NodeSpec{NodeID: 101, Name: "r1", Role: control.RoleRelay})
	e.UpsertNode(NodeSpec{NodeID: 102, Name: "r2", Role: control.RoleRelay, Standby: true})
	e.UpsertNode(NodeSpec{NodeID: 103, Name: "r3", Role: control.RoleRelay, Standby: true})

	e.SetAllowedLinks([]LinkSpec{
		{Dialer: 1, Listener: 101},
		{Dialer: 101, Listener: 2},
		{Dialer: 1, Listener: 102},
		{Dialer: 102, Listener: 2},
		{Dialer: 1, Listener: 103},
		{Dialer: 103, Listener: 2},
	})

	set := func(u, v uint8, up bool, rtt, loss float64) {
		e.UpdateLinkReport(u, []control.LinkMetrics{{PeerID: v, Up: up, RTTP50Ms: rtt, LossPct: loss}})
		e.UpdateLinkReport(v, []control.LinkMetrics{{PeerID: u, Up: up, RTTP50Ms: rtt, LossPct: loss}})
	}
	set(1, 101, true, 5, 0)
	set(101, 2, true, 5, 0)
	set(1, 102, true, 20, 0)
	set(102, 2, true, 20, 0) // backup cost 40
	set(1, 103, true, 25, 0)
	set(103, 2, true, 25, 0) // backup cost 50

	t0 := time.Unix(8000, 0)
	fibs, _ := e.ComputeAll(t0)
	fe, ok := findEntry(fibs[1], "10.200.2.0/24")
	if !ok || !slices.Equal(fe.PrimaryPath, []uint8{101, 2}) || !slices.Equal(fe.BackupPath, []uint8{102, 2}) {
		t.Fatalf("initial paths unexpected: primary=%v backup=%v", fe.PrimaryPath, fe.BackupPath)
	}

	// Small jitter: 102 rises to cost 58 while 103 is cost 50 (~14% better, below 30% hysteresis).
	set(1, 102, true, 29, 0)
	set(102, 2, true, 29, 0)
	fibs, _ = e.ComputeAll(t0.Add(5 * time.Second))
	if fe, _ := findEntry(fibs[1], "10.200.2.0/24"); !slices.Equal(fe.BackupPath, []uint8{102, 2}) {
		t.Fatalf("expected backup hysteresis to keep [102 2], got %v", fe.BackupPath)
	}

	// Significant improvement: 103 drops to cost 20 (65% better than 58) -> switches backup to [103 2].
	set(1, 103, true, 10, 0)
	set(103, 2, true, 10, 0)
	fibs, _ = e.ComputeAll(t0.Add(10 * time.Second))
	if fe, _ := findEntry(fibs[1], "10.200.2.0/24"); !slices.Equal(fe.BackupPath, []uint8{103, 2}) {
		t.Fatalf("expected >30%% improvement to switch backup to [103 2], got %v", fe.BackupPath)
	}

	// Backup failure: 103 goes down -> immediately switches backup back to [102 2].
	set(1, 103, false, 0, 100)
	fibs, _ = e.ComputeAll(t0.Add(15 * time.Second))
	if fe, _ := findEntry(fibs[1], "10.200.2.0/24"); !slices.Equal(fe.BackupPath, []uint8{102, 2}) {
		t.Fatalf("expected backup failure to switch back to [102 2], got %v", fe.BackupPath)
	}
}

func TestDualStackSelectionAndHysteresis(t *testing.T) {
	e := NewEngine(DefaultPolicy())
	e.UpsertNode(NodeSpec{NodeID: 1, Name: "hkg", Role: control.RoleOversea, Endpoint: "1.1.1.1:9444", EndpointV6: "[2001:db8::1]:9444", Prefixes: []string{"10.200.1.0/24"}})
	e.UpsertNode(NodeSpec{NodeID: 4, Name: "sin", Role: control.RoleOversea, Endpoint: "4.4.4.4:9444", EndpointV6: "[2001:db8::4]:9444", Prefixes: []string{"10.200.4.0/24"}})
	e.UpsertNode(NodeSpec{NodeID: 8, Name: "sjc", Role: control.RoleOversea, Endpoint: "8.8.8.8:9444", EndpointV6: "[2001:db8::8]:9444", Prefixes: []string{"10.200.8.0/24"}})
	e.UpsertNode(NodeSpec{NodeID: 101, Name: "relay", Role: control.RoleRelay, Endpoint: "101.101.101.101:9444"}) // v4-only

	e.SetAllowedLinks([]LinkSpec{
		{Dialer: 1, Listener: 8},
		{Dialer: 4, Listener: 8},
		{Dialer: 101, Listener: 1},
	})

	// 1. PeersFor must only propagate EndpointV6 when both endpoints support IPv6.
	peers101 := e.PeersFor(101)
	if len(peers101) != 1 || peers101[0].EndpointV6 != "" {
		t.Fatalf("expected v4-only relay peer without EndpointV6, got %+v", peers101)
	}
	peers1 := e.PeersFor(1)
	found8 := false
	for _, p := range peers1 {
		if p.NodeID == 8 {
			found8 = true
			if p.EndpointV6 != "[2001:db8::8]:9444" {
				t.Fatalf("expected EndpointV6 on dual-stack peer 8, got %+v", p)
			}
		}
	}
	if !found8 {
		t.Fatal("missing peer 8 in PeersFor(1)")
	}

	setDual := func(u, v uint8, fam string, up bool, rtt, loss float64) {
		e.UpdateLinkReport(u, []control.LinkMetrics{{PeerID: v, Family: fam, Up: up, RTTP50Ms: rtt, LossPct: loss}})
		e.UpdateLinkReport(v, []control.LinkMetrics{{PeerID: u, Family: fam, Up: up, RTTP50Ms: rtt, LossPct: loss}})
	}

	// 1<->8: v6 (148ms) significantly faster than v4 (187ms) -> pick v6.
	setDual(1, 8, control.LinkFamilyV4, true, 187, 0)
	setDual(1, 8, control.LinkFamilyV6, true, 148, 0)
	// 4<->8: v4 (164ms) slightly faster than v6 (169ms) -> pick v4.
	setDual(4, 8, control.LinkFamilyV4, true, 164, 0)
	setDual(4, 8, control.LinkFamilyV6, true, 169, 0)

	t0 := time.Unix(9000, 0)
	e.ComputeAll(t0)
	fams := e.SnapshotActiveFamilies()
	if fams["1-8"] != control.LinkFamilyV6 {
		t.Fatalf("expected 1-8 active family v6, got %q", fams["1-8"])
	}
	if fams["4-8"] != control.LinkFamilyV4 {
		t.Fatalf("expected 4-8 active family v4, got %q", fams["4-8"])
	}

	// Small jitter on 4<->8 (v6 160ms vs v4 164ms, ~2.4% < 15% hysteresis) must not flap.
	setDual(4, 8, control.LinkFamilyV6, true, 160, 0)
	e.ComputeAll(t0.Add(120 * time.Second))
	if got := e.SnapshotActiveFamilies()["4-8"]; got != control.LinkFamilyV4 {
		t.Fatalf("expected 4-8 to stay on v4 due to hysteresis, got %q", got)
	}

	// 1<->8 v6 fails -> immediate failover to v4.
	setDual(1, 8, control.LinkFamilyV6, false, 0, 100)
	t1 := t0.Add(130 * time.Second)
	e.ComputeAll(t1)
	if got := e.SnapshotActiveFamilies()["1-8"]; got != control.LinkFamilyV4 {
		t.Fatalf("expected immediate failover of 1-8 to v4, got %q", got)
	}

	// 1<->8 v6 recovers -> stays on v4 during HoldDown (60s) and DegradeConfirm (30s).
	setDual(1, 8, control.LinkFamilyV6, true, 148, 0)
	e.ComputeAll(t1.Add(30 * time.Second))
	if got := e.SnapshotActiveFamilies()["1-8"]; got != control.LinkFamilyV4 {
		t.Fatalf("expected 1-8 to stay on v4 during hold-down, got %q", got)
	}
	e.ComputeAll(t1.Add(61 * time.Second)) // starts degradeSince
	if got := e.SnapshotActiveFamilies()["1-8"]; got != control.LinkFamilyV4 {
		t.Fatalf("expected 1-8 to stay on v4 during degrade confirm, got %q", got)
	}
	e.ComputeAll(t1.Add(92 * time.Second)) // past DegradeConfirm
	if got := e.SnapshotActiveFamilies()["1-8"]; got != control.LinkFamilyV6 {
		t.Fatalf("expected 1-8 to recover back to v6 after hold-down+degrade confirm, got %q", got)
	}
}

func TestTailAndJitterCost(t *testing.T) {
	// 1. Backward compatibility when RTTP95Ms and JitterMs are unset (0).
	{
		e := NewEngine(DefaultPolicy())
		e.UpsertNode(NodeSpec{NodeID: 1, Name: "a", Role: control.RoleOversea, Prefixes: []string{"10.200.1.0/24"}})
		e.UpsertNode(NodeSpec{NodeID: 2, Name: "b", Role: control.RoleOversea, Prefixes: []string{"10.200.2.0/24"}})
		e.SetAllowedLinks([]LinkSpec{{Dialer: 1, Listener: 2}})
		e.UpdateLinkReport(1, []control.LinkMetrics{{PeerID: 2, Up: true, RTTP50Ms: 50}})
		e.UpdateLinkReport(2, []control.LinkMetrics{{PeerID: 1, Up: true, RTTP50Ms: 50}})
		e.ComputeAll(time.Unix(10000, 0))
		paths := e.SnapshotPaths()
		if len(paths) != 1 || paths[0].Cost != 50 {
			t.Fatalf("expected exact cost 50 when p95/jitter unset, got %+v", paths)
		}
	}

	// 2. Path selection prefers stable path (cost 181) over heavy tail/jitter path (P50=150, P95=230, Jit=25 -> cost 215).
	{
		e := NewEngine(DefaultPolicy())
		e.UpsertNode(NodeSpec{NodeID: 1, Name: "a", Role: control.RoleOversea, Prefixes: []string{"10.200.1.0/24"}})
		e.UpsertNode(NodeSpec{NodeID: 2, Name: "b", Role: control.RoleOversea, Prefixes: []string{"10.200.2.0/24"}})
		e.UpsertNode(NodeSpec{NodeID: 3, Name: "c", Role: control.RoleOversea})
		e.SetAllowedLinks([]LinkSpec{
			{Dialer: 1, Listener: 2},
			{Dialer: 1, Listener: 3},
			{Dialer: 3, Listener: 2},
		})
		set := func(u, v uint8, p50, p95, jit float64) {
			e.UpdateLinkReport(u, []control.LinkMetrics{{PeerID: v, Up: true, RTTP50Ms: p50, RTTP95Ms: p95, JitterMs: jit}})
			e.UpdateLinkReport(v, []control.LinkMetrics{{PeerID: u, Up: true, RTTP50Ms: p50, RTTP95Ms: p95, JitterMs: jit}})
		}
		// Direct 1<->2: 150 + 0.5*(230-150) + 1.0*25 = 215.
		set(1, 2, 150, 230, 25)
		// Via 3: (90 + 0.5*0.5 + 0.25) * 2 = 181.
		set(1, 3, 90, 90.5, 0.25)
		set(3, 2, 90, 90.5, 0.25)

		fibs, _ := e.ComputeAll(time.Unix(10100, 0))
		fe, ok := findEntry(fibs[1], "10.200.2.0/24")
		if !ok || !slices.Equal(fe.PrimaryPath, []uint8{3, 2}) {
			t.Fatalf("expected stable path [3 2] (cost 181) over jittery [2] (cost 215), got %v ok=%v", fe.PrimaryPath, ok)
		}
		if got := e.SnapshotPaths()[0].Cost; got != 181 {
			t.Fatalf("expected cost 181, got %.2f", got)
		}
	}

	// 3. Dual-stack active_family prefers cleaner v4 over jittery v6 with lower P50.
	{
		e := NewEngine(DefaultPolicy())
		e.UpsertNode(NodeSpec{NodeID: 1, Name: "hkg", Role: control.RoleOversea, Endpoint: "1.1.1.1:9444", EndpointV6: "[2001:db8::1]:9444", Prefixes: []string{"10.200.1.0/24"}})
		e.UpsertNode(NodeSpec{NodeID: 8, Name: "sjc", Role: control.RoleOversea, Endpoint: "8.8.8.8:9444", EndpointV6: "[2001:db8::8]:9444", Prefixes: []string{"10.200.8.0/24"}})
		e.SetAllowedLinks([]LinkSpec{{Dialer: 1, Listener: 8}})
		setDual := func(fam string, p50, p95, jit float64) {
			e.UpdateLinkReport(1, []control.LinkMetrics{{PeerID: 8, Family: fam, Up: true, RTTP50Ms: p50, RTTP95Ms: p95, JitterMs: jit}})
			e.UpdateLinkReport(8, []control.LinkMetrics{{PeerID: 1, Family: fam, Up: true, RTTP50Ms: p50, RTTP95Ms: p95, JitterMs: jit}})
		}
		setDual(control.LinkFamilyV6, 148, 228, 25)  // 148 + 40 + 25 = 213
		setDual(control.LinkFamilyV4, 188, 189, 0.3) // 188 + 0.5 + 0.3 = 188.8

		e.ComputeAll(time.Unix(10200, 0))
		if got := e.SnapshotActiveFamilies()["1-8"]; got != control.LinkFamilyV4 {
			t.Fatalf("expected active family v4 (cost 188.8) over jittery v6 (cost 213), got %q", got)
		}
	}
}

func TestAutoDrainAndReconnect(t *testing.T) {
	e := NewEngine(DefaultPolicy())
	e.UpsertNode(NodeSpec{NodeID: 12, Name: "edge-b", Role: control.RoleDomestic, Prefixes: []string{"10.200.12.0/24"}})
	e.UpsertNode(NodeSpec{NodeID: 1, Name: "edge-a", Role: control.RoleOversea, Prefixes: []string{"10.200.1.0/24"}})
	e.UpsertNode(NodeSpec{NodeID: 101, Name: "relay-1", Role: control.RoleRelay})
	e.UpsertNode(NodeSpec{NodeID: 102, Name: "relay-2", Role: control.RoleRelay, Standby: true})
	e.SetAllowedLinks([]LinkSpec{
		{Dialer: 12, Listener: 101},
		{Dialer: 12, Listener: 102},
		{Dialer: 101, Listener: 1},
		{Dialer: 102, Listener: 1},
	})
	setLink := func(u, v uint8, rtt float64) {
		e.UpdateLinkReport(u, []control.LinkMetrics{{PeerID: v, Up: true, RTTP50Ms: rtt}})
		e.UpdateLinkReport(v, []control.LinkMetrics{{PeerID: u, Up: true, RTTP50Ms: rtt}})
	}
	setLink(12, 101, 5)
	setLink(101, 1, 5)
	setLink(12, 102, 5)
	setLink(102, 1, 5)

	now := time.Unix(20000, 0)
	fibs, _ := e.ComputeAll(now)
	if fe, ok := findEntry(fibs[12], "10.200.1.0/24"); !ok || !slices.Equal(fe.PrimaryPath, []uint8{101, 1}) {
		t.Fatalf("expected initial path via 101, got %v ok=%v", fe.PrimaryPath, ok)
	}

	// Auto-drain shifts traffic immediately to standby 102.
	if ok, changed := e.SetAutoDrain(101, true, "graceful shutdown", now); !ok || !changed {
		t.Fatalf("expected SetAutoDrain true to change state: ok=%v changed=%v", ok, changed)
	}
	now = now.Add(time.Second)
	fibs, _ = e.ComputeAll(now)
	if fe, ok := findEntry(fibs[12], "10.200.1.0/24"); !ok || !slices.Equal(fe.PrimaryPath, []uint8{102, 1}) {
		t.Fatalf("expected auto-drained path via 102, got %v ok=%v", fe.PrimaryPath, ok)
	}

	// Re-registration automatically clears auto-drain.
	if changed := e.SetNodeOnline(101, true, now.Add(time.Second)); !changed {
		t.Fatal("expected SetNodeOnline(true) to clear auto-drain")
	}
	for _, n := range e.SnapshotNodes() {
		if n.NodeID == 101 && n.Drain {
			t.Fatal("expected node 101 drain cleared after re-registration")
		}
	}

	// Manual operator drain takes ownership and cannot be cleared by agent or re-registration.
	if !e.SetDrain(101, true, "manual maintenance", now) {
		t.Fatal("SetDrain manual failed")
	}
	if ok, changed := e.SetAutoDrain(101, true, "graceful shutdown", now); !ok || changed {
		t.Fatalf("auto-drain over manual drain must be no-op: ok=%v changed=%v", ok, changed)
	}
	if ok, changed := e.SetAutoDrain(101, false, "agent request", now); ok || changed {
		t.Fatalf("agent auto-undrain must be rejected on manual drain: ok=%v changed=%v", ok, changed)
	}
	if changed := e.SetNodeOnline(101, true, now.Add(2*time.Second)); changed {
		t.Fatal("re-registration must not clear manual operator drain")
	}
	for _, n := range e.SnapshotNodes() {
		if n.NodeID == 101 && !n.Drain {
			t.Fatal("expected manual drain to persist after auto-undrain and re-registration")
		}
	}

	// Manual undrain clears it cleanly.
	if !e.SetDrain(101, false, "done", now.Add(3*time.Second)) {
		t.Fatal("manual undrain failed")
	}
	for _, n := range e.SnapshotNodes() {
		if n.NodeID == 101 && n.Drain {
			t.Fatal("expected node 101 undrained after manual undrain")
		}
	}

	// Promoting an auto-drain to manual drain protects it from re-registration auto-clear.
	e.SetAutoDrain(101, true, "graceful shutdown", now.Add(4*time.Second))
	e.SetDrain(101, true, "operator hold", now.Add(5*time.Second))
	if changed := e.SetNodeOnline(101, true, now.Add(6*time.Second)); changed {
		t.Fatal("promoted manual drain must not be cleared by re-registration")
	}
}

func TestSuspectedDeadNodeEviction(t *testing.T) {
	build := func() (*Engine, time.Time) {
		e := NewEngine(DefaultPolicy())
		e.UpsertNode(NodeSpec{NodeID: 12, Name: "edge-b", Role: control.RoleDomestic, Prefixes: []string{"10.200.12.0/24"}})
		e.UpsertNode(NodeSpec{NodeID: 1, Name: "edge-a1", Role: control.RoleOversea, Prefixes: []string{"10.200.1.0/24"}})
		e.UpsertNode(NodeSpec{NodeID: 4, Name: "edge-a2", Role: control.RoleOversea, Prefixes: []string{"10.200.4.0/24"}})
		e.UpsertNode(NodeSpec{NodeID: 8, Name: "edge-a3", Role: control.RoleOversea, Prefixes: []string{"10.200.8.0/24"}})
		e.UpsertNode(NodeSpec{NodeID: 101, Name: "relay-1", Role: control.RoleRelay})
		e.UpsertNode(NodeSpec{NodeID: 102, Name: "relay-2", Role: control.RoleRelay, Standby: true})
		e.SetAllowedLinks([]LinkSpec{
			{Dialer: 12, Listener: 101},
			{Dialer: 12, Listener: 102},
			{Dialer: 101, Listener: 1},
			{Dialer: 101, Listener: 4},
			{Dialer: 101, Listener: 8},
			{Dialer: 102, Listener: 1},
			{Dialer: 102, Listener: 4},
			{Dialer: 102, Listener: 8},
			{Dialer: 1, Listener: 4},
			{Dialer: 1, Listener: 8},
			{Dialer: 4, Listener: 8},
		})
		now := time.Unix(30000, 0)
		for _, id := range []uint8{1, 4, 8, 12, 101, 102} {
			e.SetNodeOnline(id, true, now)
		}
		set := func(u, v uint8, rtt float64) {
			e.UpdateLinkReportAt(u, []control.LinkMetrics{{PeerID: v, Up: true, RTTP50Ms: rtt}}, now)
			e.UpdateLinkReportAt(v, []control.LinkMetrics{{PeerID: u, Up: true, RTTP50Ms: rtt}}, now)
		}
		set(12, 101, 5)
		set(12, 102, 5)
		set(101, 1, 3)
		set(101, 4, 40)
		set(101, 8, 150)
		set(102, 1, 5)
		set(102, 4, 35)
		set(102, 8, 155)
		set(1, 4, 45)
		set(1, 8, 145)
		set(4, 8, 160)
		e.ComputeAll(now)
		return e, now
	}

	// 1. Single neighbor down while 101 is online -> NOT suspected (stays on 101 via detour).
	{
		e, now := build()
		now = now.Add(time.Second)
		e.UpdateLinkReportAt(8, []control.LinkMetrics{{PeerID: 101, Up: false}}, now)
		fibs, _ := e.ComputeAll(now)
		if fe, ok := findEntry(fibs[12], "10.200.8.0/24"); !ok || !slices.Contains(fe.PrimaryPath, 101) {
			t.Fatalf("single neighbor down while online must not suspect 101: got %v ok=%v", fe.PrimaryPath, ok)
		}

		// 2. Second neighbor down within window -> 101 suspected, all paths move off 101 to 102 immediately!
		now = now.Add(200 * time.Millisecond)
		if changed := e.UpdateLinkReportAt(1, []control.LinkMetrics{{PeerID: 101, Up: false}}, now); !changed {
			t.Fatal("expected 2nd neighbor down to trigger changedUp")
		}
		fibs, _ = e.ComputeAll(now)
		for _, dst := range []string{"10.200.1.0/24", "10.200.4.0/24", "10.200.8.0/24"} {
			if fe, ok := findEntry(fibs[12], dst); !ok || slices.Contains(fe.PrimaryPath, 101) || !slices.Contains(fe.PrimaryPath, 102) {
				t.Fatalf("expected %s to evacuate suspect 101 onto standby 102, got %v ok=%v", dst, fe.PrimaryPath, ok)
			}
		}

		// 3. Suspect expires cleanly after defaultSuspectTTL; standby recovery waits for HoldDown + DegradeConfirm.
		now = now.Add(defaultSuspectTTL + time.Second)
		e.ComputeAll(now)
		if len(e.suspectNodes) != 0 {
			t.Fatalf("expected suspect list cleared after TTL, got %v", e.suspectNodes)
		}
		now = now.Add(61 * time.Second)
		e.ComputeAll(now)
		now = now.Add(31 * time.Second)
		fibs, _ = e.ComputeAll(now)
		if fe, ok := findEntry(fibs[12], "10.200.4.0/24"); !ok || !slices.Contains(fe.PrimaryPath, 101) {
			t.Fatalf("expected recovery back to 101 after TTL + HoldDown + DegradeConfirm, got %v ok=%v", fe.PrimaryPath, ok)
		}
	}

	// 4. Control-plane disconnect alone (0 neighbor down) preserves Fail-Static.
	{
		e, now := build()
		now = now.Add(time.Second)
		if changed := e.SetNodeOnline(101, false, now); changed {
			t.Fatal("offline alone with 0 down reports must not mark suspect (Fail-Static)")
		}
		fibs, _ := e.ComputeAll(now)
		if fe, ok := findEntry(fibs[12], "10.200.1.0/24"); !ok || !slices.Equal(fe.PrimaryPath, []uint8{101, 1}) {
			t.Fatalf("Fail-Static violated: got %v ok=%v", fe.PrimaryPath, ok)
		}

		// 1st neighbor down after offline -> immediately suspected.
		now = now.Add(time.Second)
		e.UpdateLinkReportAt(8, []control.LinkMetrics{{PeerID: 101, Up: false}}, now)
		fibs, _ = e.ComputeAll(now)
		if fe, ok := findEntry(fibs[12], "10.200.1.0/24"); !ok || slices.Contains(fe.PrimaryPath, 101) {
			t.Fatalf("expected offline + 1 neighbor down to evacuate 101, got %v ok=%v", fe.PrimaryPath, ok)
		}
	}

	// 5. Reverse order: 1 neighbor down first, then SetNodeOnline(false) -> immediately suspected.
	{
		e, now := build()
		now = now.Add(time.Second)
		e.UpdateLinkReportAt(8, []control.LinkMetrics{{PeerID: 101, Up: false}}, now)
		now = now.Add(500 * time.Millisecond)
		if changed := e.SetNodeOnline(101, false, now); !changed {
			t.Fatal("expected offline after recent down report to mark suspect")
		}
		fibs, _ := e.ComputeAll(now)
		if fe, ok := findEntry(fibs[12], "10.200.1.0/24"); !ok || slices.Contains(fe.PrimaryPath, 101) {
			t.Fatalf("expected reverse-order offline+down to evacuate 101, got %v ok=%v", fe.PrimaryPath, ok)
		}
	}

	// 6. Dual-stack single-family flap (v4 down, v6 up) does NOT trigger suspect.
	{
		e := NewEngine(DefaultPolicy())
		e.UpsertNode(NodeSpec{NodeID: 1, Name: "a", Role: control.RoleOversea, Endpoint: "1.1.1.1:9444", EndpointV6: "[2001:db8::1]:9444", Prefixes: []string{"10.200.1.0/24"}})
		e.UpsertNode(NodeSpec{NodeID: 4, Name: "b", Role: control.RoleOversea, Endpoint: "4.4.4.4:9444", EndpointV6: "[2001:db8::4]:9444", Prefixes: []string{"10.200.4.0/24"}})
		e.UpsertNode(NodeSpec{NodeID: 8, Name: "c", Role: control.RoleOversea, Endpoint: "8.8.8.8:9444", EndpointV6: "[2001:db8::8]:9444", Prefixes: []string{"10.200.8.0/24"}})
		e.SetAllowedLinks([]LinkSpec{{Dialer: 1, Listener: 4}, {Dialer: 4, Listener: 8}, {Dialer: 1, Listener: 8}})
		now := time.Unix(40000, 0)
		for _, id := range []uint8{1, 4, 8} {
			e.SetNodeOnline(id, true, now)
		}
		for _, p := range [][2]uint8{{1, 4}, {4, 8}, {1, 8}} {
			for _, fam := range []string{control.LinkFamilyV4, control.LinkFamilyV6} {
				e.UpdateLinkReportAt(p[0], []control.LinkMetrics{{PeerID: p[1], Family: fam, Up: true, RTTP50Ms: 10}}, now)
				e.UpdateLinkReportAt(p[1], []control.LinkMetrics{{PeerID: p[0], Family: fam, Up: true, RTTP50Ms: 10}}, now)
			}
		}
		e.ComputeAll(now)
		now = now.Add(time.Second)
		e.SetNodeOnline(4, false, now)
		// Only v4 flips down while v6 stays up.
		e.UpdateLinkReportAt(1, []control.LinkMetrics{
			{PeerID: 4, Family: control.LinkFamilyV4, Up: false},
			{PeerID: 4, Family: control.LinkFamilyV6, Up: true, RTTP50Ms: 10},
		}, now)
		e.ComputeAll(now)
		for _, ev := range e.SnapshotEvents() {
			if ev.SrcNode == 4 && len(ev.Reason) > 0 && slices.Contains([]byte(ev.Reason), 's') && ev.OldPath == nil && ev.NewPath == nil {
				if bytesContains(ev.Reason, "suspected down") {
					t.Fatalf("dual-stack single-family flap must not suspect node 4: %+v", ev)
				}
			}
		}
	}

	// 7. Alive node sending a LinkReport immediately clears suspect; fallback keeps route when no non-suspect path exists.
	{
		e, now := build()
		now = now.Add(time.Second)
		e.UpdateLinkReportAt(8, []control.LinkMetrics{{PeerID: 101, Up: false}}, now)
		e.UpdateLinkReportAt(1, []control.LinkMetrics{{PeerID: 101, Up: false}}, now)
		fibs, _ := e.ComputeAll(now)
		if fe, ok := findEntry(fibs[12], "10.200.4.0/24"); !ok || slices.Contains(fe.PrimaryPath, 101) {
			t.Fatalf("expected 101 suspected and avoided, got %v ok=%v", fe.PrimaryPath, ok)
		}
		now = now.Add(time.Second)
		if changed := e.UpdateLinkReportAt(101, []control.LinkMetrics{{PeerID: 4, Up: true, RTTP50Ms: 40}}, now); !changed {
			t.Fatal("expected alive report from 101 to clear suspect")
		}
		// Break 102 completely and re-suspect 101 via 1 & 8 -> 12->4 via 101 must remain reachable via fallback!
		e.UpdateLinkReportAt(12, []control.LinkMetrics{{PeerID: 102, Up: false}}, now)
		e.UpdateLinkReportAt(102, []control.LinkMetrics{{PeerID: 12, Up: false}}, now)
		e.UpdateLinkReportAt(1, []control.LinkMetrics{{PeerID: 101, Up: true, RTTP50Ms: 3}}, now)
		e.UpdateLinkReportAt(8, []control.LinkMetrics{{PeerID: 101, Up: true, RTTP50Ms: 150}}, now)
		e.ComputeAll(now)
		now = now.Add(time.Second)
		e.UpdateLinkReportAt(1, []control.LinkMetrics{{PeerID: 101, Up: false}}, now)
		e.UpdateLinkReportAt(8, []control.LinkMetrics{{PeerID: 101, Up: false}}, now)
		fibs, _ = e.ComputeAll(now)
		if fe, ok := findEntry(fibs[12], "10.200.4.0/24"); !ok || !slices.Equal(fe.PrimaryPath, []uint8{101, 4}) {
			t.Fatalf("fallback when no non-suspect path exists must keep [101 4], got %v ok=%v", fe.PrimaryPath, ok)
		}
	}
}

func TestReloadConfigPreservesRuntimeDrain(t *testing.T) {
	e := NewEngine(DefaultPolicy())
	e.UpsertNode(NodeSpec{NodeID: 1, Name: "ov-1", Role: control.RoleOversea, Prefixes: []string{"10.200.1.0/24"}})
	e.UpsertNode(NodeSpec{NodeID: 2, Name: "ov-2", Role: control.RoleOversea, Prefixes: []string{"10.200.2.0/24"}})
	e.UpsertNode(NodeSpec{NodeID: 3, Name: "ov-3", Role: control.RoleOversea, Prefixes: []string{"10.200.3.0/24"}})
	e.SetAllowedLinks([]LinkSpec{{Dialer: 1, Listener: 2}, {Dialer: 2, Listener: 3}})

	now := time.Unix(10000, 0)
	e.SetDrain(1, true, "manual maint", now)
	e.SetAutoDrain(2, true, "graceful shutdown", now)
	e.UpdateLinkReportAt(1, []control.LinkMetrics{{PeerID: 2, Up: true, RTTP50Ms: 5}}, now)
	e.UpdateLinkReportAt(2, []control.LinkMetrics{{PeerID: 3, Up: true, RTTP50Ms: 5}}, now)

	// Invalid reload must not mutate state.
	if _, err := e.ReloadConfig(DefaultPolicy(), []NodeSpec{{NodeID: 1, Name: "ov-1", Role: control.RoleOversea}}, nil, []PathPolicy{
		{SrcNode: 1, DstNode: 2, Via: []uint8{1}},
	}, now.Add(time.Second)); err == nil {
		t.Fatal("expected invalid path policy reload to fail")
	}
	if len(e.SnapshotNodes()) != 3 {
		t.Fatalf("failed reload mutated nodes: got %d", len(e.SnapshotNodes()))
	}

	// Valid reload removes node 3 and adds node 4 while omitting Drain flags on 1 and 2.
	removed, err := e.ReloadConfig(
		Policy{TailWeight: 1.5, JitterWeight: 2.0, LossWeight: 60, MaxLossPct: 5, LoadWeight: 10, HysteresisRatio: 0.25, DegradeConfirm: 10 * time.Second, HoldDown: 20 * time.Second},
		[]NodeSpec{
			{NodeID: 1, Name: "ov-1", Role: control.RoleOversea, Prefixes: []string{"10.200.1.0/24"}},
			{NodeID: 2, Name: "ov-2", Role: control.RoleOversea, Prefixes: []string{"10.200.2.0/24"}},
			{NodeID: 4, Name: "ov-4", Role: control.RoleOversea, Prefixes: []string{"10.200.4.0/24"}},
		},
		[]LinkSpec{{Dialer: 1, Listener: 2}, {Dialer: 2, Listener: 4}},
		[]PathPolicy{{SrcNode: 1, DstNode: 4, Via: []uint8{2}, Mode: PathPolicyStrict}},
		now.Add(2*time.Second),
	)
	if err != nil {
		t.Fatalf("ReloadConfig: %v", err)
	}
	if !slices.Equal(removed, []uint8{3}) {
		t.Fatalf("expected removed=[3], got %v", removed)
	}
	if got := e.Policy().TailWeight; got != 1.5 {
		t.Fatalf("expected updated tail_weight=1.5, got %v", got)
	}
	var d1, d2 bool
	for _, n := range e.SnapshotNodes() {
		if n.NodeID == 1 {
			d1 = n.Drain
		}
		if n.NodeID == 2 {
			d2 = n.Drain
		}
	}
	if !d1 || !d2 {
		t.Fatalf("expected runtime drains preserved (d1=%v, d2=%v)", d1, d2)
	}
	if ad := e.SnapshotAutoDrained(); !slices.Equal(ad, []uint8{2}) {
		t.Fatalf("expected autoDrained=[2] preserved, got %v", ad)
	}
	for _, rep := range e.SnapshotLinks() {
		for _, m := range rep.Links {
			if m.PeerID == 3 || rep.NodeID == 3 {
				t.Fatalf("expected stale link for removed node 3 pruned, got from=%d to=%d", rep.NodeID, m.PeerID)
			}
		}
	}
	if len(e.SnapshotPathPolicies()) != 1 {
		t.Fatalf("expected 1 path policy after reload, got %d", len(e.SnapshotPathPolicies()))
	}
}

func bytesContains(s, substr string) bool {
	for i := 0; i+len(substr) <= len(s); i++ {
		if s[i:i+len(substr)] == substr {
			return true
		}
	}
	return false
}
