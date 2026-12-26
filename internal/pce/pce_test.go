package pce

import (
	"slices"
	"testing"
	"time"

	"github.com/soasurs/quiver/internal/control"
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
