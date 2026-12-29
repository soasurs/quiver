package controller

import (
	"context"
	"encoding/json/v2"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/quic-go/quic-go"

	"github.com/soasurs/quiver/internal/control"
	"github.com/soasurs/quiver/internal/pce"
	"github.com/soasurs/quiver/internal/pki"
)

func reserveUDPAddr(t *testing.T) string {
	t.Helper()
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatalf("reserveUDPAddr: %v", err)
	}
	addr := conn.LocalAddr().String()
	_ = conn.Close()
	return addr
}

func startHACluster(t *testing.T, leaseMs, hbMs int) (servers [3]*Server, addrs [3]string, caPEM, caKeyPEM, ctrlCert, ctrlKey []byte) {
	t.Helper()
	var err error
	caPEM, caKeyPEM, err = pki.GenerateCA("Test HA CA", 24*time.Hour)
	if err != nil {
		t.Fatalf("GenerateCA: %v", err)
	}
	ctrlCert, ctrlKey, err = pki.IssueControllerCert(caPEM, caKeyPEM, nil, []netip.Addr{netip.MustParseAddr("127.0.0.1")}, 24*time.Hour)
	if err != nil {
		t.Fatalf("IssueControllerCert: %v", err)
	}

	ids := [3]string{"ctrl-a", "ctrl-b", "ctrl-c"}
	prios := [3]int{100, 80, 60}
	for i := range 3 {
		addrs[i] = reserveUDPAddr(t)
	}
	nodes := []pce.NodeSpec{
		{NodeID: 1, Name: "ov-1", Role: control.RoleOversea, Endpoint: "203.0.113.1:9444"},
		{NodeID: 2, Name: "ov-2", Role: control.RoleOversea, Endpoint: "203.0.113.2:9444"},
	}
	links := []pce.LinkSpec{{Dialer: 1, Listener: 2}}

	for i := range 3 {
		var peers []HAPeerConfig
		for j := range 3 {
			if i == j {
				continue
			}
			peers = append(peers, HAPeerConfig{ID: ids[j], Addr: addrs[j], Priority: prios[j]})
		}
		srv, err := NewServer(ServerOptions{
			ListenAddr: addrs[i],
			HTTPAddr:   "127.0.0.1:0",
			CAPEM:      caPEM,
			CertPEM:    ctrlCert,
			KeyPEM:     ctrlKey,
			Warmup:     0,
			HA: HAConfig{
				Enabled:     true,
				ID:          ids[i],
				Priority:    prios[i],
				Peers:       peers,
				LeaseMs:     leaseMs,
				HeartbeatMs: hbMs,
			},
			Nodes:        nodes,
			AllowedLinks: links,
		})
		if err != nil {
			for k := range i {
				_ = servers[k].Close()
			}
			t.Fatalf("NewServer %s: %v", ids[i], err)
		}
		servers[i] = srv
	}
	for i := range 3 {
		servers[i].Start()
	}
	t.Cleanup(func() {
		for _, srv := range servers {
			if srv != nil {
				_ = srv.Close()
			}
		}
	})
	return
}

func waitForSingleLeader(t *testing.T, servers []*Server, timeout time.Duration) *Server {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		var leaders []*Server
		for _, s := range servers {
			if s != nil && s.IsLeader() {
				leaders = append(leaders, s)
			}
		}
		if len(leaders) == 1 {
			return leaders[0]
		}
		if len(leaders) > 1 {
			t.Fatalf("split brain detected: %d concurrent leaders", len(leaders))
		}
		time.Sleep(25 * time.Millisecond)
	}
	t.Fatal("timed out waiting for single HA leader")
	return nil
}

func TestThreeControllerElectionAndFailover(t *testing.T) {
	servers, _, caPEM, caKeyPEM, _, _ := startHACluster(t, 800, 150)

	// Priority 100 (ctrl-a) should win initial election.
	leader := waitForSingleLeader(t, servers[:], 4*time.Second)
	if leader.HASnapshot().ID != "ctrl-a" {
		t.Fatalf("expected ctrl-a (prio 100) as initial leader, got %s", leader.HASnapshot().ID)
	}

	// Verify standby omits Peers in RegisterResp and marks IsLeader=false.
	c1, k1, err := pki.IssueNodeCert(caPEM, caKeyPEM, 1, "ov-1", 24*time.Hour)
	if err != nil {
		t.Fatalf("IssueNodeCert: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	tlsCfg, err := pki.LoadClientTLSConfig(caPEM, c1, k1, pki.ControllerDNSName, pki.ControlALPN)
	if err != nil {
		t.Fatalf("LoadClientTLSConfig: %v", err)
	}
	standby := servers[1]
	conn, err := quic.DialAddr(ctx, standby.ListenAddr().String(), tlsCfg, &quic.Config{})
	if err != nil {
		t.Fatalf("DialAddr standby: %v", err)
	}
	defer conn.CloseWithError(0, "done")
	stream, err := conn.OpenStreamSync(ctx)
	if err != nil {
		t.Fatalf("OpenStreamSync: %v", err)
	}
	defer stream.Close()
	if err := control.WriteMessage(stream, control.MsgRegister, control.RegisterReq{NodeID: 1, Name: "ov-1", Role: control.RoleOversea}); err != nil {
		t.Fatalf("register: %v", err)
	}
	env, err := control.ReadEnvelope(stream)
	if err != nil || env.Type != control.MsgRegisterResp {
		t.Fatalf("register_resp: env=%+v err=%v", env, err)
	}
	regResp, err := control.DecodePayload[control.RegisterResp](env)
	if err != nil || !regResp.Accepted {
		t.Fatalf("register rejected: %+v err=%v", regResp, err)
	}
	if regResp.IsLeader || regResp.LeaderID != "ctrl-a" || len(regResp.Peers) != 0 {
		t.Fatalf("standby RegisterResp unexpected: %+v", regResp)
	}

	// Kill ctrl-a -> ctrl-b (prio 80) should win failover.
	_ = servers[0].Close()
	servers[0] = nil
	next := waitForSingleLeader(t, servers[1:], 4*time.Second)
	if next.HASnapshot().ID != "ctrl-b" {
		t.Fatalf("expected ctrl-b failover leader, got %s", next.HASnapshot().ID)
	}
}

func TestHAPartitionStepDownNoSplitBrain(t *testing.T) {
	servers, _, _, _, _, _ := startHACluster(t, 600, 120)

	leader := waitForSingleLeader(t, servers[:], 4*time.Second)
	if leader != servers[0] {
		t.Fatalf("expected ctrl-a as initial leader, got %s", leader.HASnapshot().ID)
	}

	// Simulate losing both peers (network partition isolating ctrl-a).
	_ = servers[1].Close()
	_ = servers[2].Close()
	servers[1] = nil
	servers[2] = nil

	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) && leader.IsLeader() {
		time.Sleep(25 * time.Millisecond)
	}
	if leader.IsLeader() {
		t.Fatal("isolated leader must step down after losing quorum lease")
	}
}

func TestHAGracefulStepDownAndManualDrainReplication(t *testing.T) {
	servers, _, _, _, _, _ := startHACluster(t, 800, 150)

	leader := waitForSingleLeader(t, servers[:], 4*time.Second)

	// Drain node 1 on leader via HTTP API.
	leaderBase := "http://" + leader.HTTPAddr().String()
	drainResp, err := http.Post(leaderBase+"/api/nodes/1/drain", "application/json", strings.NewReader(`{"drain":true,"reason":"ha-maint"}`))
	if err != nil || drainResp.StatusCode != http.StatusOK {
		t.Fatalf("leader drain expected 200, got resp=%v err=%v", drainResp, err)
	}
	drainResp.Body.Close()

	// Standby must reject drain mutation with 409 Conflict.
	standby := servers[1]
	if standby == leader {
		standby = servers[2]
	}
	sbBase := "http://" + standby.HTTPAddr().String()
	sbResp, err := http.Post(sbBase+"/api/nodes/2/drain", "application/json", strings.NewReader(`{"drain":true}`))
	if err != nil || sbResp.StatusCode != http.StatusConflict {
		t.Fatalf("standby drain expected 409, got resp=%v err=%v", sbResp, err)
	}
	sbResp.Body.Close()

	// Wait for manual drain to replicate to standby via heartbeat.
	deadline := time.Now().Add(2 * time.Second)
	replicated := false
	for time.Now().Before(deadline) && !replicated {
		for _, n := range standby.engine.SnapshotNodes() {
			if n.NodeID == 1 && n.Drain {
				replicated = true
				break
			}
		}
		if !replicated {
			time.Sleep(25 * time.Millisecond)
		}
	}
	if !replicated {
		t.Fatal("expected manual drain on node 1 to replicate to standby")
	}

	// Trigger graceful stepdown via POST /api/ha/stepdown.
	sdResp, err := http.Post(leaderBase+"/api/ha/stepdown", "application/json", nil)
	if err != nil || sdResp.StatusCode != http.StatusOK {
		t.Fatalf("stepdown expected 200, got resp=%v err=%v", sdResp, err)
	}
	var sdBody struct {
		OK          bool `json:"ok"`
		SteppedDown bool `json:"stepped_down"`
	}
	if err := json.UnmarshalRead(sdResp.Body, &sdBody); err != nil {
		t.Fatalf("decode stepdown: %v", err)
	}
	sdResp.Body.Close()
	if !sdBody.OK || !sdBody.SteppedDown {
		t.Fatalf("unexpected stepdown body: %+v", sdBody)
	}

	// Wait for a different leader to take over and retain the replicated drain on node 1.
	newLeader := waitForSingleLeader(t, servers[:], 4*time.Second)
	if newLeader == leader {
		t.Fatal("expected a different controller to win leadership after graceful stepdown")
	}
	var drained bool
	for _, n := range newLeader.engine.SnapshotNodes() {
		if n.NodeID == 1 {
			drained = n.Drain
		}
	}
	if !drained {
		t.Fatal("expected promoted leader to retain replicated manual drain on node 1")
	}
}

func TestHAClusterALPNRejectsNodeCert(t *testing.T) {
	servers, _, caPEM, caKeyPEM, _, _ := startHACluster(t, 800, 150)
	_ = waitForSingleLeader(t, servers[:], 4*time.Second)

	// Issue a regular node cert (NOT a controller cert) and dial with ClusterALPN.
	nodeCert, nodeKey, err := pki.IssueNodeCert(caPEM, caKeyPEM, 1, "ov-1", 24*time.Hour)
	if err != nil {
		t.Fatalf("IssueNodeCert: %v", err)
	}
	tlsCfg, err := pki.LoadClientTLSConfig(caPEM, nodeCert, nodeKey, pki.ControllerDNSName, pki.ClusterALPN)
	if err != nil {
		t.Fatalf("LoadClientTLSConfig: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	conn, err := quic.DialAddr(ctx, servers[0].ListenAddr().String(), tlsCfg, &quic.Config{})
	if err != nil {
		return // rejected during handshake
	}
	defer conn.CloseWithError(0, "done")
	stream, err := conn.OpenStreamSync(ctx)
	if err != nil {
		return // rejected before stream open
	}
	defer stream.Close()
	_ = control.WriteMessage(stream, control.MsgHAVoteReq, control.HAVoteReq{Term: 99, CandidateID: "evil"})
	_ = stream.SetReadDeadline(time.Now().Add(1 * time.Second))
	if _, err := control.ReadEnvelope(stream); err == nil {
		t.Fatal("expected node cert on ClusterALPN to be rejected")
	}
}

func TestHALeaderDisruptionGuardAndStandbyColdStart(t *testing.T) {
	servers, _, caPEM, caKeyPEM, _, _ := startHACluster(t, 800, 150)
	leader := waitForSingleLeader(t, servers[:], 4*time.Second)

	// (a) Active leader holding quorum must reject a rogue higher-term HAVoteReq without stepping down.
	origTerm := leader.HASnapshot().Term
	voteResp := leader.ha.handleVoteReq(control.HAVoteReq{
		Term:        origTerm + 5,
		CandidateID: "rogue",
		Priority:    999,
	})
	if voteResp.Granted || voteResp.Reason != "active leader quorum" {
		t.Fatalf("expected active leader to reject rogue vote, got %+v", voteResp)
	}
	if !leader.IsLeader() || leader.HASnapshot().Term != origTerm {
		t.Fatalf("rogue vote disrupted active leader: isLeader=%v term=%d (want %d)", leader.IsLeader(), leader.HASnapshot().Term, origTerm)
	}

	// (b) Cold-start HA standby with empty leaderID must send ha_role="standby", is_leader=false, and omit Peers.
	soloAddr := reserveUDPAddr(t)
	peerAddr := reserveUDPAddr(t)
	sbSrv, err := NewServer(ServerOptions{
		ListenAddr: soloAddr,
		CAPEM:      caPEM,
		CertPEM:    servers[0].opts.CertPEM,
		KeyPEM:     servers[0].opts.KeyPEM,
		Warmup:     0,
		HA: HAConfig{
			Enabled:     true,
			ID:          "ctrl-cold",
			Priority:    50,
			LeaseMs:     6000,
			HeartbeatMs: 1500,
			Peers: []HAPeerConfig{
				{ID: "ctrl-unreachable-1", Addr: peerAddr, Priority: 100},
				{ID: "ctrl-unreachable-2", Addr: reserveUDPAddr(t), Priority: 80},
			},
		},
		Nodes: []pce.NodeSpec{
			{NodeID: 1, Name: "ov-1", Role: control.RoleOversea, Endpoint: "203.0.113.1:9444"},
			{NodeID: 2, Name: "ov-2", Role: control.RoleOversea, Endpoint: "203.0.113.2:9444"},
		},
		AllowedLinks: []pce.LinkSpec{{Dialer: 1, Listener: 2}},
	})
	if err != nil {
		t.Fatalf("NewServer cold standby: %v", err)
	}
	sbSrv.Start()
	defer sbSrv.Close()

	c1, k1, err := pki.IssueNodeCert(caPEM, caKeyPEM, 1, "ov-1", 24*time.Hour)
	if err != nil {
		t.Fatalf("IssueNodeCert: %v", err)
	}
	tlsCfg, err := pki.LoadClientTLSConfig(caPEM, c1, k1, pki.ControllerDNSName, pki.ControlALPN)
	if err != nil {
		t.Fatalf("LoadClientTLSConfig: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	conn, err := quic.DialAddr(ctx, sbSrv.ListenAddr().String(), tlsCfg, &quic.Config{})
	if err != nil {
		t.Fatalf("DialAddr cold standby: %v", err)
	}
	defer conn.CloseWithError(0, "done")
	stream, err := conn.OpenStreamSync(ctx)
	if err != nil {
		t.Fatalf("OpenStreamSync: %v", err)
	}
	defer stream.Close()
	if err := control.WriteMessage(stream, control.MsgRegister, control.RegisterReq{NodeID: 1, Name: "ov-1", Role: control.RoleOversea}); err != nil {
		t.Fatalf("register: %v", err)
	}
	env, err := control.ReadEnvelope(stream)
	if err != nil || env.Type != control.MsgRegisterResp {
		t.Fatalf("register_resp: env=%+v err=%v", env, err)
	}
	regResp, err := control.DecodePayload[control.RegisterResp](env)
	if err != nil || !regResp.Accepted {
		t.Fatalf("register rejected: %+v err=%v", regResp, err)
	}
	if regResp.IsLeader || regResp.HARole != HARoleStandby || regResp.LeaderID != "" || len(regResp.Peers) != 0 {
		t.Fatalf("expected cold-start standby RegisterResp (ha_role=standby, is_leader=false, leader_id=\"\", no peers), got %+v", regResp)
	}
}

func TestCanonicalConfigHashDeterminism(t *testing.T) {
	basePolicy := pce.DefaultPolicy()
	baseNodes := []pce.NodeSpec{
		{NodeID: 1, Name: "ov-1", Role: control.RoleOversea, Endpoint: "203.0.113.1:9444", Prefixes: []string{"10.200.1.0/24", "fd20:200:1::/48"}},
		{NodeID: 2, Name: "ov-2", Role: control.RoleOversea, Endpoint: "203.0.113.2:9444", Prefixes: []string{"10.200.2.0/24"}},
		{NodeID: 101, Name: "relay-1", Role: control.RoleRelay, Endpoint: "198.51.100.1:9444"},
	}
	baseLinks := []pce.LinkSpec{
		{Dialer: 1, Listener: 2},
		{Dialer: 101, Listener: 1},
		{Dialer: 101, Listener: 2},
	}
	basePoliciesMap, err := pce.ValidatePathPolicies([]pce.PathPolicy{
		{SrcNode: 1, DstNode: 2, Via: []uint8{101}, Mode: pce.PathPolicyPrefer},
	})
	if err != nil {
		t.Fatalf("ValidatePathPolicies base: %v", err)
	}
	var basePolicies []pce.PathPolicy
	for _, pp := range basePoliciesMap {
		basePolicies = append(basePolicies, pp)
	}
	baseRevoked, err := pki.ParseSerialSet([]string{"0xAABB", "00:11:22"})
	if err != nil {
		t.Fatalf("ParseSerialSet base: %v", err)
	}
	var baseRevList []string
	for s := range baseRevoked {
		baseRevList = append(baseRevList, s)
	}

	h1 := computeClusterConfigHash(basePolicy, baseNodes, baseLinks, basePolicies, baseRevokedSlice(baseRevList))
	if len(h1) != 64 {
		t.Fatalf("expected 64-char sha256 hex digest, got %q", h1)
	}

	// Reordered slices, zero-value Policy (fills defaults), reversed canonical PathPolicy,
	// unmasked CIDR prefixes, and differently formatted revoked serials must yield the exact same hash.
	reorderedNodes := []pce.NodeSpec{
		{NodeID: 101, Name: "relay-1", Role: control.RoleRelay, Endpoint: "198.51.100.1:9444"},
		{NodeID: 2, Name: "ov-2", Role: control.RoleOversea, Endpoint: "203.0.113.2:9444", Prefixes: []string{"10.200.2.5/24"}},
		{NodeID: 1, Name: "ov-1", Role: control.RoleOversea, Endpoint: "203.0.113.1:9444", Prefixes: []string{" fd20:200:1::1/48 ", "10.200.1.9/24"}},
	}
	reorderedLinks := []pce.LinkSpec{
		{Dialer: 101, Listener: 2},
		{Dialer: 101, Listener: 1},
		{Dialer: 1, Listener: 2},
	}
	revPoliciesMap, err := pce.ValidatePathPolicies([]pce.PathPolicy{
		{SrcNode: 2, DstNode: 1, Via: []uint8{101}, Mode: ""},
	})
	if err != nil {
		t.Fatalf("ValidatePathPolicies rev: %v", err)
	}
	var revPolicies []pce.PathPolicy
	for _, pp := range revPoliciesMap {
		revPolicies = append(revPolicies, pp)
	}
	revRevoked, err := pki.ParseSerialSet([]string{"001122", "aa:bb"})
	if err != nil {
		t.Fatalf("ParseSerialSet rev: %v", err)
	}
	var revRevList []string
	for s := range revRevoked {
		revRevList = append(revRevList, s)
	}
	h2 := computeClusterConfigHash(pce.Policy{}, reorderedNodes, reorderedLinks, revPolicies, baseRevokedSlice(revRevList))
	if h1 != h2 {
		t.Fatalf("expected canonical identical hash, got h1=%s h2=%s", h1, h2)
	}

	// Mutating any cluster-relevant field must change the hash.
	changedPolicy := basePolicy
	changedPolicy.MaxLossPct = 20.0
	if h := computeClusterConfigHash(changedPolicy, baseNodes, baseLinks, basePolicies, baseRevList); h == h1 {
		t.Fatal("expected policy change to alter config hash")
	}
	changedNodes := append([]pce.NodeSpec(nil), baseNodes...)
	changedNodes[0].QuotaPenalty = 5.0
	if h := computeClusterConfigHash(basePolicy, changedNodes, baseLinks, basePolicies, baseRevList); h == h1 {
		t.Fatal("expected node change to alter config hash")
	}
	changedLinks := append([]pce.LinkSpec(nil), baseLinks...)
	changedLinks[0].Endpoint = "203.0.113.2:9999"
	if h := computeClusterConfigHash(basePolicy, baseNodes, changedLinks, basePolicies, baseRevList); h == h1 {
		t.Fatal("expected link change to alter config hash")
	}
	if h := computeClusterConfigHash(basePolicy, baseNodes, baseLinks, nil, baseRevList); h == h1 {
		t.Fatal("expected path_policy change to alter config hash")
	}
	if h := computeClusterConfigHash(basePolicy, baseNodes, baseLinks, basePolicies, append(baseRevList, "deadbeef")); h == h1 {
		t.Fatal("expected revoked_serials change to alter config hash")
	}
}

func baseRevokedSlice(in []string) []string {
	out := make([]string, len(in))
	copy(out, in)
	return out
}

func TestHAConfigDriftDetectionAndResolution(t *testing.T) {
	servers, _, caPEM, _, ctrlCert, ctrlKey := startHACluster(t, 800, 150)
	leader := waitForSingleLeader(t, servers[:], 4*time.Second)

	baseNodes := []pce.NodeSpec{
		{NodeID: 1, Name: "ov-1", Role: control.RoleOversea, Endpoint: "203.0.113.1:9444"},
		{NodeID: 2, Name: "ov-2", Role: control.RoleOversea, Endpoint: "203.0.113.2:9444"},
	}
	baseLinks := []pce.LinkSpec{{Dialer: 1, Listener: 2}}
	baseHash := servers[0].ConfigHash()
	if baseHash == "" {
		t.Fatal("expected non-empty initial ConfigHash")
	}

	// Wait until all 3 controllers have exchanged matching hashes.
	deadline := time.Now().Add(3 * time.Second)
	allSeen := false
	for time.Now().Before(deadline) {
		ok := true
		for _, srv := range servers {
			snap := srv.HASnapshot()
			if snap.ConfigDrift || snap.ConfigHash != baseHash {
				ok = false
				break
			}
			for _, p := range snap.Peers {
				if p.ConfigHash != baseHash || p.ConfigDrift {
					ok = false
					break
				}
			}
		}
		if ok {
			allSeen = true
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if !allSeen {
		t.Fatal("expected all 3 controllers to converge on matching ConfigHash with no drift")
	}

	// Runtime manual drain on leader must NOT trigger config drift.
	leaderBase := "http://" + leader.HTTPAddr().String()
	drainResp, err := http.Post(leaderBase+"/api/nodes/1/drain", "application/json", strings.NewReader(`{"drain":true,"reason":"test"}`))
	if err != nil || drainResp.StatusCode != http.StatusOK {
		t.Fatalf("drain request failed: resp=%v err=%v", drainResp, err)
	}
	drainResp.Body.Close()
	time.Sleep(250 * time.Millisecond)
	for _, srv := range servers {
		if snap := srv.HASnapshot(); snap.ConfigDrift {
			t.Fatalf("runtime drain caused false config drift on %s: %+v", snap.ID, snap)
		}
	}

	// Reload ctrl-a with a modified policy -> all 3 must report drift while quorum stays intact.
	newPolicy := pce.DefaultPolicy()
	newPolicy.MaxLossPct = 25.0
	reloadOpts := ReloadOptions{
		CAPEM:        caPEM,
		CertPEM:      ctrlCert,
		KeyPEM:       ctrlKey,
		Policy:       newPolicy,
		Nodes:        baseNodes,
		AllowedLinks: baseLinks,
	}
	resA, err := servers[0].Reload(reloadOpts)
	if err != nil {
		t.Fatalf("ctrl-a reload: %v", err)
	}
	if resA.ConfigHash == "" || resA.ConfigHash == baseHash {
		t.Fatalf("expected new ConfigHash after reload, got %q (base %q)", resA.ConfigHash, baseHash)
	}

	deadline = time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if servers[0].HASnapshot().ConfigDrift && servers[1].HASnapshot().ConfigDrift && servers[2].HASnapshot().ConfigDrift {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	for i, srv := range servers {
		if !srv.HASnapshot().ConfigDrift {
			t.Fatalf("expected controller[%d] to report ConfigDrift=true, got %+v", i, srv.HASnapshot())
		}
	}
	if !servers[0].IsLeader() {
		t.Fatal("advisory config drift must not disrupt active leader quorum")
	}

	// Verify /api/topology surfaces config_hash and config_drift.
	topoResp, err := http.Get("http://" + servers[0].HTTPAddr().String() + "/api/topology")
	if err != nil || topoResp.StatusCode != http.StatusOK {
		t.Fatalf("GET /api/topology failed: resp=%v err=%v", topoResp, err)
	}
	var topoBody struct {
		HA HASnapshot `json:"ha"`
	}
	if err := json.UnmarshalRead(topoResp.Body, &topoBody); err != nil {
		t.Fatalf("decode topology: %v", err)
	}
	topoResp.Body.Close()
	if !topoBody.HA.ConfigDrift || topoBody.HA.ConfigHash != resA.ConfigHash {
		t.Fatalf("unexpected /api/topology ha snapshot: %+v", topoBody.HA)
	}

	// Reload ctrl-b to match ctrl-a -> ctrl-b should STILL see ctrl-c drifted via relayed PeerConfigHashes.
	if _, err := servers[1].Reload(reloadOpts); err != nil {
		t.Fatalf("ctrl-b reload: %v", err)
	}
	deadline = time.Now().Add(3 * time.Second)
	relayedSeen := false
	for time.Now().Before(deadline) {
		snapA := servers[0].HASnapshot()
		snapB := servers[1].HASnapshot()
		aMatchesB := false
		aDriftsC := false
		for _, p := range snapA.Peers {
			if p.ID == "ctrl-b" && !p.ConfigDrift && p.ConfigHash == resA.ConfigHash {
				aMatchesB = true
			}
			if p.ID == "ctrl-c" && p.ConfigDrift && p.ConfigHash == baseHash {
				aDriftsC = true
			}
		}
		bDriftsC := false
		for _, p := range snapB.Peers {
			if p.ID == "ctrl-c" && p.ConfigDrift && p.ConfigHash == baseHash {
				bDriftsC = true
			}
		}
		if aMatchesB && aDriftsC && bDriftsC {
			relayedSeen = true
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if !relayedSeen {
		t.Fatalf("expected relayed sibling drift visibility: A=%+v B=%+v", servers[0].HASnapshot(), servers[1].HASnapshot())
	}

	// Reload ctrl-c to match -> all 3 clear drift.
	if _, err := servers[2].Reload(reloadOpts); err != nil {
		t.Fatalf("ctrl-c reload: %v", err)
	}
	deadline = time.Now().Add(3 * time.Second)
	cleared := false
	for time.Now().Before(deadline) {
		if !servers[0].HASnapshot().ConfigDrift && !servers[1].HASnapshot().ConfigDrift && !servers[2].HASnapshot().ConfigDrift {
			cleared = true
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if !cleared {
		t.Fatalf("expected drift cleared across all 3 controllers: A=%+v B=%+v C=%+v",
			servers[0].HASnapshot(), servers[1].HASnapshot(), servers[2].HASnapshot())
	}
}
