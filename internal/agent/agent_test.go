package agent

import (
	"bytes"
	"encoding/json/v2"
	"net"
	"net/http"
	"net/netip"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/soasurs/quiver/internal/control"
	"github.com/soasurs/quiver/internal/controller"
	"github.com/soasurs/quiver/internal/forward"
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

func TestAgentHotReloadIdentityAndCRL(t *testing.T) {
	caPEM, caKeyPEM, err := pki.GenerateCA("Test CA", 24*time.Hour)
	if err != nil {
		t.Fatalf("GenerateCA: %v", err)
	}
	c1a, k1a, err := pki.IssueNodeCert(caPEM, caKeyPEM, 1, "n1", 24*time.Hour)
	if err != nil {
		t.Fatalf("IssueNodeCert 1a: %v", err)
	}
	c1b, k1b, err := pki.IssueNodeCert(caPEM, caKeyPEM, 1, "n1", 24*time.Hour)
	if err != nil {
		t.Fatalf("IssueNodeCert 1b: %v", err)
	}
	c2, k2, err := pki.IssueNodeCert(caPEM, caKeyPEM, 2, "n2", 24*time.Hour)
	if err != nil {
		t.Fatalf("IssueNodeCert 2: %v", err)
	}
	_, leaf2, _, err := pki.LoadIdentity(caPEM, c2, k2)
	if err != nil {
		t.Fatalf("LoadIdentity node 2: %v", err)
	}
	revSerial2 := pki.FormatSerial(leaf2.SerialNumber)

	cfg1 := Config{
		NodeID:          1,
		Name:            "n1",
		Role:            control.RoleOversea,
		ListenAddr:      "127.0.0.1:0",
		ProbeIntervalMs: 100,
	}
	ag1, err := New(Options{Config: cfg1, CAPEM: caPEM, CertPEM: c1a, KeyPEM: k1a})
	if err != nil {
		t.Fatalf("New ag1: %v", err)
	}
	ag1.Start()
	defer ag1.Close()

	cfg2 := Config{
		NodeID:          2,
		Name:            "n2",
		Role:            control.RoleOversea,
		ListenAddr:      "127.0.0.1:0",
		ProbeIntervalMs: 100,
		StaticPeers: []control.PeerInfo{
			{NodeID: 1, Name: "n1", Role: control.RoleOversea, Endpoint: ag1.LocalDataAddr().String(), Dial: true},
		},
	}
	ag2, err := New(Options{Config: cfg2, CAPEM: caPEM, CertPEM: c2, KeyPEM: k2})
	if err != nil {
		t.Fatalf("New ag2: %v", err)
	}
	ag1.pool.SyncPeers([]control.PeerInfo{
		{NodeID: 2, Name: "n2", Role: control.RoleOversea, Dial: false},
	})
	ag2.Start()
	defer ag2.Close()

	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) && (!ag1.pool.IsPeerUp(2) || !ag2.pool.IsPeerUp(1)) {
		time.Sleep(25 * time.Millisecond)
	}
	if !ag1.pool.IsPeerUp(2) || !ag2.pool.IsPeerUp(1) {
		t.Fatalf("expected initial link up (ag1->2=%v ag2->1=%v)", ag1.pool.IsPeerUp(2), ag2.pool.IsPeerUp(1))
	}

	// Invalid reload fails cleanly without affecting live link.
	if err := ag1.Reload(cfg1, caPEM, []byte("bad"), k1b); err == nil {
		t.Fatal("expected invalid cert reload to fail")
	}
	if !ag1.pool.IsPeerUp(2) {
		t.Fatal("failed reload must not tear down live link")
	}

	// Reload node 1 with rotated cert and revoke node 2's cert -> node 2 must be dropped.
	cfg1Next := cfg1
	cfg1Next.RevokedSerials = []string{revSerial2}
	if err := ag1.Reload(cfg1Next, caPEM, c1b, k1b); err != nil {
		t.Fatalf("ag1.Reload: %v", err)
	}
	deadline = time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) && ag1.pool.IsPeerUp(2) {
		time.Sleep(20 * time.Millisecond)
	}
	if ag1.pool.IsPeerUp(2) {
		t.Fatal("expected node 2 session torn down after CRL reload")
	}
}

func TestAgentMultiControllerRelays(t *testing.T) {
	caPEM, caKeyPEM, err := pki.GenerateCA("Test CA", 24*time.Hour)
	if err != nil {
		t.Fatalf("GenerateCA: %v", err)
	}
	ctrlCert, ctrlKey, err := pki.IssueControllerCert(caPEM, caKeyPEM, nil, []netip.Addr{netip.MustParseAddr("127.0.0.1")}, 24*time.Hour)
	if err != nil {
		t.Fatalf("IssueControllerCert: %v", err)
	}
	c1, k1, err := pki.IssueNodeCert(caPEM, caKeyPEM, 1, "ov-1", 24*time.Hour)
	if err != nil {
		t.Fatalf("IssueNodeCert 1: %v", err)
	}
	c101, k101, err := pki.IssueNodeCert(caPEM, caKeyPEM, 101, "relay-1", 24*time.Hour)
	if err != nil {
		t.Fatalf("IssueNodeCert 101: %v", err)
	}

	nodes := []pce.NodeSpec{
		{NodeID: 1, Name: "ov-1", Role: control.RoleOversea, Endpoint: "203.0.113.1:9444"},
		{NodeID: 101, Name: "relay-1", Role: control.RoleRelay},
	}
	reserveAddr := func() string {
		conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
		if err != nil {
			t.Fatalf("reserveAddr: %v", err)
		}
		addr := conn.LocalAddr().String()
		_ = conn.Close()
		return addr
	}
	addrA := reserveAddr()
	addrB := reserveAddr()

	// Two-controller HA pair (quorum=2, both healthy) behind independent relay ports.
	sA, err := controller.NewServer(controller.ServerOptions{
		ListenAddr: addrA,
		HTTPAddr:   "127.0.0.1:0",
		CAPEM:      caPEM,
		CertPEM:    ctrlCert,
		KeyPEM:     ctrlKey,
		Warmup:     0,
		HA: controller.HAConfig{
			Enabled:     true,
			ID:          "ctrl-a",
			Priority:    100,
			LeaseMs:     800,
			HeartbeatMs: 150,
			Peers:       []controller.HAPeerConfig{{ID: "ctrl-b", Addr: addrB, Priority: 80}},
		},
		Nodes: nodes,
	})
	if err != nil {
		t.Fatalf("NewServer A: %v", err)
	}
	sB, err := controller.NewServer(controller.ServerOptions{
		ListenAddr: addrB,
		HTTPAddr:   "127.0.0.1:0",
		CAPEM:      caPEM,
		CertPEM:    ctrlCert,
		KeyPEM:     ctrlKey,
		Warmup:     0,
		HA: controller.HAConfig{
			Enabled:     true,
			ID:          "ctrl-b",
			Priority:    80,
			LeaseMs:     800,
			HeartbeatMs: 150,
			Peers:       []controller.HAPeerConfig{{ID: "ctrl-a", Addr: addrA, Priority: 100}},
		},
		Nodes: nodes,
	})
	if err != nil {
		_ = sA.Close()
		t.Fatalf("NewServer B: %v", err)
	}
	sA.Start()
	defer sA.Close()
	sB.Start()
	defer sB.Close()

	// Start relay with two control_relays forwarding to ctrl-a and ctrl-b independently.
	agRelay, err := New(Options{
		Config: Config{
			NodeID:     101,
			Name:       "relay-1",
			Role:       control.RoleRelay,
			ListenAddr: "127.0.0.1:0",
			ControlRelays: []ControlRelayConfig{
				{Enabled: true, ListenAddr: "127.0.0.1:0", TargetAddr: addrA},
				{Enabled: true, ListenAddr: "127.0.0.1:0", TargetAddr: addrB},
			},
			Controllers: []ControllerGroup{
				{Name: "ctrl-a", Addrs: []string{addrA}},
				{Name: "ctrl-b", Addrs: []string{addrB}},
			},
		},
		CAPEM:   caPEM,
		CertPEM: c101,
		KeyPEM:  k101,
	})
	if err != nil {
		t.Fatalf("New relay: %v", err)
	}
	agRelay.Start()
	defer agRelay.Close()

	relayAddrs := agRelay.LocalControlRelayAddrs()
	if len(relayAddrs) != 2 {
		t.Fatalf("expected 2 control relays, got %d", len(relayAddrs))
	}

	// Edge node connects to both controllers concurrently via the relay's two relay ports.
	agEdge, err := New(Options{
		Config: Config{
			NodeID:     1,
			Name:       "ov-1",
			Role:       control.RoleOversea,
			ListenAddr: "127.0.0.1:0",
			Controllers: []ControllerGroup{
				{Name: "via-relay-a", Addrs: []string{relayAddrs[0].String()}},
				{Name: "via-relay-b", Addrs: []string{relayAddrs[1].String()}},
			},
		},
		CAPEM:   caPEM,
		CertPEM: c1,
		KeyPEM:  k1,
	})
	if err != nil {
		t.Fatalf("New edge: %v", err)
	}
	agEdge.Start()
	defer agEdge.Close()

	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		agEdge.ctrlMu.RLock()
		cnt := len(agEdge.ctrlSessions)
		agEdge.ctrlMu.RUnlock()
		if cnt == 2 {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	agEdge.ctrlMu.RLock()
	cnt := len(agEdge.ctrlSessions)
	agEdge.ctrlMu.RUnlock()
	if cnt != 2 {
		t.Fatalf("expected edge connected to 2 controllers concurrently, got %d", cnt)
	}
}

func TestAgentPortForwardsHotReload(t *testing.T) {
	caPEM, caKeyPEM, err := pki.GenerateCA("Test CA", 24*time.Hour)
	if err != nil {
		t.Fatalf("GenerateCA: %v", err)
	}
	c1, k1, err := pki.IssueNodeCert(caPEM, caKeyPEM, 1, "n1", 24*time.Hour)
	if err != nil {
		t.Fatalf("IssueNodeCert: %v", err)
	}

	// TCP echo backend A and B.
	startTCPEcho := func(tag string) net.Listener {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("tcp echo %s: %v", tag, err)
		}
		t.Cleanup(func() { _ = ln.Close() })
		go func() {
			for {
				c, err := ln.Accept()
				if err != nil {
					return
				}
				go func() {
					defer c.Close()
					buf := make([]byte, 256)
					n, err := c.Read(buf)
					if err != nil {
						return
					}
					_, _ = c.Write(append([]byte(tag+":"), buf[:n]...))
				}()
			}
		}()
		return ln
	}
	echoA := startTCPEcho("A")
	echoB := startTCPEcho("B")

	udpEcho, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
	if err != nil {
		t.Fatalf("udp echo: %v", err)
	}
	defer udpEcho.Close()
	go func() {
		buf := make([]byte, 256)
		for {
			n, addr, err := udpEcho.ReadFromUDP(buf)
			if err != nil {
				return
			}
			_, _ = udpEcho.WriteToUDP(append([]byte("U:"), buf[:n]...), addr)
		}
	}()

	cfg := Config{
		NodeID:     1,
		Name:       "n1",
		Role:       control.RoleOversea,
		ListenAddr: "127.0.0.1:0",
	}
	ag, err := New(Options{Config: cfg, CAPEM: caPEM, CertPEM: c1, KeyPEM: k1})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	ag.Start()
	defer ag.Close()

	if len(ag.ForwardTCPAddrs()) != 0 || len(ag.ForwardUDPAddrs()) != 0 {
		t.Fatalf("expected 0 initial forwards, got tcp=%d udp=%d", len(ag.ForwardTCPAddrs()), len(ag.ForwardUDPAddrs()))
	}

	reserveTCP := func() string {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("reserve tcp: %v", err)
		}
		addr := ln.Addr().String()
		_ = ln.Close()
		return addr
	}
	reserveUDP := func() string {
		u, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
		if err != nil {
			t.Fatalf("reserve udp: %v", err)
		}
		addr := u.LocalAddr().String()
		_ = u.Close()
		return addr
	}
	tcpListen := reserveTCP()
	udpListen := reserveUDP()

	// 1. Add TCP + UDP port forwards via Reload.
	cfgAdd := cfg
	cfgAdd.PortForwards = []forward.Rule{
		{Name: "tcp-fwd", Listen: tcpListen, Target: echoA.Addr().String(), Proto: "tcp"},
		{Name: "udp-fwd", Listen: udpListen, Target: udpEcho.LocalAddr().String(), Proto: "udp", IdleTimeoutSec: 10},
	}
	if err := ag.Reload(cfgAdd, caPEM, c1, k1); err != nil {
		t.Fatalf("Reload add forwards: %v", err)
	}
	checkTCP := func(want string) {
		t.Helper()
		c, err := net.DialTimeout("tcp", tcpListen, 2*time.Second)
		if err != nil {
			t.Fatalf("tcp dial: %v", err)
		}
		defer c.Close()
		_, _ = c.Write([]byte("hi"))
		_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
		buf := make([]byte, 64)
		n, err := c.Read(buf)
		if err != nil || string(buf[:n]) != want {
			t.Fatalf("tcp echo=%q err=%v want %q", buf[:n], err, want)
		}
	}
	checkTCP("A:hi")

	raddr, err := net.ResolveUDPAddr("udp", udpListen)
	if err != nil {
		t.Fatalf("resolve udp: %v", err)
	}
	uc, err := net.DialUDP("udp", nil, raddr)
	if err != nil {
		t.Fatalf("dial udp: %v", err)
	}
	_, _ = uc.Write([]byte("hi"))
	_ = uc.SetReadDeadline(time.Now().Add(2 * time.Second))
	ubuf := make([]byte, 64)
	n, err := uc.Read(ubuf)
	_ = uc.Close()
	if err != nil || string(ubuf[:n]) != "U:hi" {
		t.Fatalf("udp echo=%q err=%v want U:hi", ubuf[:n], err)
	}

	// 2. Invalid reload (bad identity or bad forward rule) must keep existing forwarders untouched.
	cfgBad := cfgAdd
	cfgBad.PortForwards = []forward.Rule{{Name: "bad", Listen: tcpListen, Target: echoB.Addr().String(), Proto: "icmp"}}
	if err := ag.Reload(cfgBad, caPEM, c1, k1); err == nil {
		t.Fatal("expected invalid proto reload to fail")
	}
	checkTCP("A:hi")
	if err := ag.Reload(cfgAdd, caPEM, []byte("bad"), k1); err == nil {
		t.Fatal("expected invalid identity reload to fail")
	}
	checkTCP("A:hi")

	// 3. Update TCP target in-place.
	cfgUpd := cfgAdd
	cfgUpd.PortForwards = []forward.Rule{
		{Name: "tcp-fwd", Listen: tcpListen, Target: echoB.Addr().String(), Proto: "tcp"},
	}
	if err := ag.Reload(cfgUpd, caPEM, c1, k1); err != nil {
		t.Fatalf("Reload update: %v", err)
	}
	checkTCP("B:hi")
	if len(ag.ForwardUDPAddrs()) != 0 {
		t.Fatalf("expected UDP forward removed, got %d", len(ag.ForwardUDPAddrs()))
	}

	// 4. Remove all forwards.
	if err := ag.Reload(cfg, caPEM, c1, k1); err != nil {
		t.Fatalf("Reload clear: %v", err)
	}
	if len(ag.ForwardTCPAddrs()) != 0 || len(ag.ForwardUDPAddrs()) != 0 {
		t.Fatalf("expected 0 forwards after clear, got tcp=%d udp=%d", len(ag.ForwardTCPAddrs()), len(ag.ForwardUDPAddrs()))
	}
}
