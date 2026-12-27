package agent

import (
	"bytes"
	"encoding/json/v2"
	"net/http"
	"net/netip"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/soasurs/quiver/internal/control"
	"github.com/soasurs/quiver/internal/controller"
	"github.com/soasurs/quiver/internal/pce"
	"github.com/soasurs/quiver/internal/pki"
	"github.com/soasurs/quiver/internal/tun"
)

func makeIPv4Packet(src, dst string, payload []byte) []byte {
	s := netip.MustParseAddr(src).As4()
	d := netip.MustParseAddr(dst).As4()
	pkt := make([]byte, 20+len(payload))
	pkt[0] = 0x45
	pkt[8] = 64
	pkt[9] = 17 // UDP
	copy(pkt[12:16], s[:])
	copy(pkt[16:20], d[:])
	copy(pkt[20:], payload)
	return pkt
}

func TestEndToEndMultiHopAndFailover(t *testing.T) {
	caCert, caKey, err := pki.GenerateCA("Quiver E2E", 0)
	if err != nil {
		t.Fatalf("GenerateCA: %v", err)
	}
	ctrlCert, ctrlKey, err := pki.IssueControllerCert(caCert, caKey, []string{"localhost"}, []netip.Addr{netip.MustParseAddr("127.0.0.1")}, 0)
	if err != nil {
		t.Fatalf("IssueControllerCert: %v", err)
	}

	// Nodes: 11 (edge-b1 domestic), 101 (relay-1 relay), 102 (relay-2 relay, penalized), 1 (edge-a1 oversea).
	// Explicit asymmetric dial directions: 11 dials 101/102; 101/102 dial 1 (1 NEVER dials 101/102).
	ctrl, err := controller.NewServer(controller.ServerOptions{
		ListenAddr: "127.0.0.1:0",
		HTTPAddr:   "127.0.0.1:0",
		CAPEM:      caCert,
		CertPEM:    ctrlCert,
		KeyPEM:     ctrlKey,
		Warmup:     500 * time.Millisecond,
		Policy:     pce.DefaultPolicy(),
		Nodes: []pce.NodeSpec{
			{NodeID: 11, Name: "edge-b1", Role: control.RoleDomestic, Prefixes: []string{"10.200.11.0/24"}},
			{NodeID: 101, Name: "relay-1", Role: control.RoleRelay},
			{NodeID: 102, Name: "relay-2", Role: control.RoleRelay, QuotaPenalty: 500},
			{NodeID: 1, Name: "edge-a1", Role: control.RoleOversea, Prefixes: []string{"10.200.1.0/24"}},
		},
		AllowedLinks: []pce.LinkSpec{
			{Dialer: 11, Listener: 101},
			{Dialer: 11, Listener: 102},
			{Dialer: 101, Listener: 1},
			{Dialer: 102, Listener: 1},
		},
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	ctrl.Start()
	defer ctrl.Close()

	dir := t.TempDir()
	newAgent := func(id uint8, name string, role control.Role, prefixes []string, ctrlAddrs []string, relayCfg ControlRelayConfig, dev tun.Device) *Agent {
		t.Helper()
		nc, nk, err := pki.IssueNodeCert(caCert, caKey, id, name, 0)
		if err != nil {
			t.Fatalf("IssueNodeCert %d: %v", id, err)
		}
		a, err := New(Options{
			Config: Config{
				NodeID:            id,
				Name:              name,
				Role:              role,
				ListenAddr:        "127.0.0.1:0",
				Prefixes:          prefixes,
				ControllerAddrs:   ctrlAddrs,
				ControllerDNS:     pki.ControllerDNSName,
				FIBCachePath:      filepath.Join(dir, name+".fib.json"),
				ReportIntervalSec: 1,
				ProbeIntervalMs:   100,
				ControlRelay:      relayCfg,
			},
			CAPEM:   caCert,
			CertPEM: nc,
			KeyPEM:  nk,
			TUN:     dev,
		})
		if err != nil {
			t.Fatalf("New agent %s: %v", name, err)
		}
		a.cfg.PublicEndpoint = a.LocalDataAddr().String()
		return a
	}

	relayCfg := ControlRelayConfig{
		Enabled:        true,
		ListenAddr:     "127.0.0.1:0",
		TargetAddr:     ctrl.ListenAddr().String(),
		IdleTimeoutSec: 30,
	}

	tunB := tun.NewChannelDevice("qv-b", 1300)
	tunA := tun.NewChannelDevice("qv-a", 1300)

	// Relays and oversea connect directly to Controller; relays expose transparent UDP control relays.
	agRelay1 := newAgent(101, "relay-1", control.RoleRelay, nil, []string{ctrl.ListenAddr().String()}, relayCfg, nil)
	agRelay2 := newAgent(102, "relay-2", control.RoleRelay, nil, []string{ctrl.ListenAddr().String()}, relayCfg, nil)
	agEdgeA := newAgent(1, "edge-a1", control.RoleOversea, []string{"10.200.1.0/24"}, []string{ctrl.ListenAddr().String()}, ControlRelayConfig{}, tunA)

	// Domestic node edge-b1 ONLY reaches Controller through relay-1 (primary) or relay-2 (backup) UDP relays!
	agEdgeB := newAgent(11, "edge-b1", control.RoleDomestic, []string{"10.200.11.0/24"}, []string{
		agRelay1.LocalControlRelayAddr().String(),
		agRelay2.LocalControlRelayAddr().String(),
	}, ControlRelayConfig{}, tunB)

	agRelay1.Start()
	agRelay2.Start()
	agEdgeA.Start()
	agEdgeB.Start()
	defer agEdgeB.Close()
	defer agRelay2.Close()
	defer agEdgeA.Close()

	// Wait for symmetric primary route via relay-1(101) and backup via relay-2(102).
	deadline := time.Now().Add(8 * time.Second)
	for time.Now().Before(deadline) {
		pB, _, ok1 := agEdgeB.FIB().Lookup(netip.MustParseAddr("10.200.1.1"), nil)
		pA, _, ok2 := agEdgeA.FIB().Lookup(netip.MustParseAddr("10.200.11.1"), nil)
		if ok1 && ok2 && slices.Equal(pB, []uint8{101, 1}) && slices.Equal(pA, []uint8{101, 11}) {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	pB, _, ok1 := agEdgeB.FIB().Lookup(netip.MustParseAddr("10.200.1.1"), nil)
	pA, _, ok2 := agEdgeA.FIB().Lookup(netip.MustParseAddr("10.200.11.1"), nil)
	if !ok1 || !ok2 || !slices.Equal(pB, []uint8{101, 1}) || !slices.Equal(pA, []uint8{101, 11}) {
		t.Fatalf("unexpected converged FIB: edgeB=%v edgeA=%v", pB, pA)
	}

	// Verify bidirectional packet forwarding through zero-TUN relay relay-1.
	fwd := makeIPv4Packet("10.200.11.1", "10.200.1.1", []byte("ping-via-relay1"))
	tunB.Inject(fwd)
	select {
	case got := <-tunA.Out():
		if !bytes.Equal(got, fwd) {
			t.Fatalf("forward packet mismatch: got %q want %q", got, fwd)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for forward packet via relay-1")
	}

	rev := makeIPv4Packet("10.200.1.1", "10.200.11.1", []byte("pong-via-relay1"))
	tunA.Inject(rev)
	select {
	case got := <-tunB.Out():
		if !bytes.Equal(got, rev) {
			t.Fatalf("reverse packet mismatch: got %q want %q", got, rev)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for reverse packet via relay-1")
	}

	// Kill primary relay relay-1 completely (kills BOTH data relay AND control UDP relay)!
	// Verify both control-plane (via relay-2 UDP relay) AND data-plane seamlessly fail over to relay-2(102).
	_ = agRelay1.Close()

	failDeadline := time.Now().Add(6 * time.Second)
	for time.Now().Before(failDeadline) {
		p, _, ok := agEdgeB.FIB().Lookup(netip.MustParseAddr("10.200.1.1"), nil)
		if ok && slices.Equal(p, []uint8{102, 1}) {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}

	delivered := false
	retryEnd := time.Now().Add(4 * time.Second)
	fwd2 := makeIPv4Packet("10.200.11.1", "10.200.1.1", []byte("ping-via-relay2"))
	for time.Now().Before(retryEnd) && !delivered {
		tunB.Inject(fwd2)
		select {
		case got := <-tunA.Out():
			if bytes.Equal(got, fwd2) {
				delivered = true
			}
		case <-time.After(250 * time.Millisecond):
		}
	}
	if !delivered {
		t.Fatal("failed to deliver packet after relay-1 failover to relay-2")
	}
}

func TestGracefulShutdownAutoDrainAndReconnect(t *testing.T) {
	caCert, caKey, err := pki.GenerateCA("Quiver Drain E2E", 0)
	if err != nil {
		t.Fatalf("GenerateCA: %v", err)
	}
	ctrlCert, ctrlKey, err := pki.IssueControllerCert(caCert, caKey, []string{"localhost"}, []netip.Addr{netip.MustParseAddr("127.0.0.1")}, 0)
	if err != nil {
		t.Fatalf("IssueControllerCert: %v", err)
	}
	ctrl, err := controller.NewServer(controller.ServerOptions{
		ListenAddr: "127.0.0.1:0",
		HTTPAddr:   "127.0.0.1:0",
		CAPEM:      caCert,
		CertPEM:    ctrlCert,
		KeyPEM:     ctrlKey,
		Warmup:     500 * time.Millisecond,
		Policy:     pce.DefaultPolicy(),
		Nodes: []pce.NodeSpec{
			{NodeID: 11, Name: "edge-b1", Role: control.RoleDomestic, Prefixes: []string{"10.200.11.0/24"}},
			{NodeID: 101, Name: "relay-1", Role: control.RoleRelay},
			{NodeID: 102, Name: "relay-2", Role: control.RoleRelay, Standby: true},
			{NodeID: 1, Name: "edge-a1", Role: control.RoleOversea, Prefixes: []string{"10.200.1.0/24"}},
		},
		AllowedLinks: []pce.LinkSpec{
			{Dialer: 11, Listener: 101},
			{Dialer: 11, Listener: 102},
			{Dialer: 101, Listener: 1},
			{Dialer: 102, Listener: 1},
		},
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	ctrl.Start()
	defer ctrl.Close()

	dir := t.TempDir()
	newAgent := func(id uint8, name string, role control.Role, prefixes []string, dev tun.Device) *Agent {
		t.Helper()
		nc, nk, err := pki.IssueNodeCert(caCert, caKey, id, name, 0)
		if err != nil {
			t.Fatalf("IssueNodeCert %d: %v", id, err)
		}
		a, err := New(Options{
			Config: Config{
				NodeID:            id,
				Name:              name,
				Role:              role,
				ListenAddr:        "127.0.0.1:0",
				Prefixes:          prefixes,
				ControllerAddrs:   []string{ctrl.ListenAddr().String()},
				ControllerDNS:     pki.ControllerDNSName,
				FIBCachePath:      filepath.Join(dir, name+".fib.json"),
				ReportIntervalSec: 1,
				ProbeIntervalMs:   100,
			},
			CAPEM:   caCert,
			CertPEM: nc,
			KeyPEM:  nk,
			TUN:     dev,
		})
		if err != nil {
			t.Fatalf("New agent %s: %v", name, err)
		}
		a.cfg.PublicEndpoint = a.LocalDataAddr().String()
		return a
	}

	agR1 := newAgent(101, "relay-1", control.RoleRelay, nil, nil)
	agR2 := newAgent(102, "relay-2", control.RoleRelay, nil, nil)
	agA := newAgent(1, "edge-a1", control.RoleOversea, []string{"10.200.1.0/24"}, tun.NewChannelDevice("qv-da", 1300))
	agB := newAgent(11, "edge-b1", control.RoleDomestic, []string{"10.200.11.0/24"}, tun.NewChannelDevice("qv-db", 1300))
	agR1.Start()
	agA.Start()
	agB.Start()
	defer agB.Close()
	defer agA.Close()

	// Wait for deterministic initial convergence via relay-1 before bringing up standby relay-2.
	deadline := time.Now().Add(6 * time.Second)
	for time.Now().Before(deadline) {
		if p, _, ok := agB.FIB().Lookup(netip.MustParseAddr("10.200.1.1"), nil); ok && slices.Equal(p, []uint8{101, 1}) {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if p, _, ok := agB.FIB().Lookup(netip.MustParseAddr("10.200.1.1"), nil); !ok || !slices.Equal(p, []uint8{101, 1}) {
		t.Fatalf("expected initial path via 101, got %v ok=%v", p, ok)
	}

	agR2.Start()
	defer agR2.Close()
	backupDeadline := time.Now().Add(6 * time.Second)
	for time.Now().Before(backupDeadline) {
		resp, err := http.Get("http://" + ctrl.HTTPAddr().String() + "/api/topology")
		if err == nil {
			var body struct {
				Paths []pce.ActivePath `json:"paths"`
			}
			_ = json.UnmarshalRead(resp.Body, &body)
			_ = resp.Body.Close()
			ready := false
			for _, p := range body.Paths {
				if p.SrcNode == 1 && p.DstNode == 11 && slices.Equal(p.Backup, []uint8{102, 11}) {
					ready = true
					break
				}
			}
			if ready {
				break
			}
		}
		time.Sleep(50 * time.Millisecond)
	}

	// GracefulShutdown sends MsgNodeDrain and waits grace period before closing sockets.
	done := make(chan error, 1)
	go func() {
		done <- agR1.GracefulShutdown(500 * time.Millisecond)
	}()

	// Before relay-1 finishes exiting, edge-b1 must already switch to standby relay-2!
	switchedBeforeExit := false
	checkEnd := time.Now().Add(480 * time.Millisecond)
	for time.Now().Before(checkEnd) {
		if p, _, ok := agB.FIB().Lookup(netip.MustParseAddr("10.200.1.1"), nil); ok && slices.Equal(p, []uint8{102, 1}) {
			switchedBeforeExit = true
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if err := <-done; err != nil {
		t.Fatalf("GracefulShutdown: %v", err)
	}
	if !switchedBeforeExit {
		t.Fatal("expected edge-b1 to switch to relay-2 during relay-1 graceful shutdown drain window")
	}

	isDrained := func(id uint8) bool {
		t.Helper()
		resp, err := http.Get("http://" + ctrl.HTTPAddr().String() + "/api/topology")
		if err != nil {
			t.Fatalf("GET /api/topology: %v", err)
		}
		defer resp.Body.Close()
		var body struct {
			Nodes []pce.NodeSpec `json:"nodes"`
		}
		if err := json.UnmarshalRead(resp.Body, &body); err != nil {
			t.Fatalf("decode /api/topology: %v", err)
		}
		for _, n := range body.Nodes {
			if n.NodeID == id {
				return n.Drain
			}
		}
		return false
	}
	if !isDrained(101) {
		t.Fatal("expected relay-1 marked drained after GracefulShutdown")
	}

	// Starting a fresh relay-1 instance clears auto-drain on re-registration.
	agR1New := newAgent(101, "relay-1", control.RoleRelay, nil, nil)
	agR1New.Start()
	defer agR1New.Close()

	reRegDeadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(reRegDeadline) && isDrained(101) {
		time.Sleep(30 * time.Millisecond)
	}
	if isDrained(101) {
		t.Fatal("expected relay-1 auto-drain cleared after re-registration")
	}
}
