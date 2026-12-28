package controller

import (
	"context"
	"encoding/json/v2"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/quic-go/quic-go"

	"github.com/soasurs/quiver/internal/control"
	"github.com/soasurs/quiver/internal/pce"
	"github.com/soasurs/quiver/internal/pki"
)

func TestMonotonicRestartEpoch(t *testing.T) {
	caPEM, caKeyPEM, err := pki.GenerateCA("Test CA", 24*time.Hour)
	if err != nil {
		t.Fatalf("GenerateCA: %v", err)
	}
	ctrlCert, ctrlKey, err := pki.IssueControllerCert(caPEM, caKeyPEM, nil, nil, 24*time.Hour)
	if err != nil {
		t.Fatalf("IssueControllerCert: %v", err)
	}

	s1, err := NewServer(ServerOptions{
		ListenAddr: "127.0.0.1:0",
		CAPEM:      caPEM,
		CertPEM:    ctrlCert,
		KeyPEM:     ctrlKey,
	})
	if err != nil {
		t.Fatalf("NewServer(1): %v", err)
	}
	ep1 := s1.Epoch()
	_ = s1.Close()

	const minExpectedMs uint64 = 1_000_000_000_000
	if ep1 <= minExpectedMs {
		t.Fatalf("expected epoch > %d (UnixMilli), got %d", minExpectedMs, ep1)
	}

	time.Sleep(5 * time.Millisecond)

	s2, err := NewServer(ServerOptions{
		ListenAddr: "127.0.0.1:0",
		CAPEM:      caPEM,
		CertPEM:    ctrlCert,
		KeyPEM:     ctrlKey,
	})
	if err != nil {
		t.Fatalf("NewServer(2): %v", err)
	}
	ep2 := s2.Epoch()
	_ = s2.Close()

	if ep2 <= ep1 {
		t.Fatalf("expected restarted epoch (%d) > previous epoch (%d)", ep2, ep1)
	}
}

func TestControllerPathPoliciesConfig(t *testing.T) {
	caPEM, caKeyPEM, err := pki.GenerateCA("Test CA", 24*time.Hour)
	if err != nil {
		t.Fatalf("GenerateCA: %v", err)
	}
	ctrlCert, ctrlKey, err := pki.IssueControllerCert(caPEM, caKeyPEM, nil, nil, 24*time.Hour)
	if err != nil {
		t.Fatalf("IssueControllerCert: %v", err)
	}

	cfgJSON := `{
		"listen_addr": "127.0.0.1:0",
		"http_addr": "127.0.0.1:0",
		"path_policies": [
			{"src_node": 11, "dst_node": 3, "via": [1], "avoid": [2], "mode": "prefer"}
		]
	}`
	var cfg Config
	if err := json.Unmarshal([]byte(cfgJSON), &cfg); err != nil {
		t.Fatalf("unmarshal config: %v", err)
	}

	srv, err := NewServer(cfg.ToServerOptions(caPEM, ctrlCert, ctrlKey, nil))
	if err != nil {
		t.Fatalf("NewServer with valid path_policies: %v", err)
	}
	srv.Start()
	defer srv.Close()

	url := fmt.Sprintf("http://%s/api/topology", srv.HTTPAddr().String())
	resp, err := http.Get(url)
	if err != nil {
		t.Fatalf("GET /api/topology: %v", err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read topology body: %v", err)
	}
	compact := strings.ReplaceAll(strings.ReplaceAll(string(body), " ", ""), "\n", "")
	if !strings.Contains(compact, `"via":[1]`) || !strings.Contains(compact, `"avoid":[2]`) {
		t.Fatalf("expected path_policies integer arrays in /api/topology, got:\n%s", body)
	}

	// Invalid policy must be rejected at server init.
	if _, err := NewServer(ServerOptions{
		ListenAddr:   "127.0.0.1:0",
		CAPEM:        caPEM,
		CertPEM:      ctrlCert,
		KeyPEM:       ctrlKey,
		PathPolicies: []pce.PathPolicy{{SrcNode: 11, DstNode: 3, Via: []uint8{1}, Avoid: []uint8{1}}},
	}); err == nil {
		t.Fatal("expected NewServer to reject overlapping via/avoid policy")
	}
}

func TestRegisterRespBeforePeerSyncRace(t *testing.T) {
	const numAgents = 40
	caPEM, caKeyPEM, err := pki.GenerateCA("Test CA", 24*time.Hour)
	if err != nil {
		t.Fatalf("GenerateCA: %v", err)
	}
	ctrlCert, ctrlKey, err := pki.IssueControllerCert(caPEM, caKeyPEM, []string{pki.ControllerDNSName}, []netip.Addr{netip.MustParseAddr("127.0.0.1")}, 24*time.Hour)
	if err != nil {
		t.Fatalf("IssueControllerCert: %v", err)
	}

	var nodes []pce.NodeSpec
	type cred struct{ c, k []byte }
	creds := make([]cred, numAgents)
	for i := range numAgents {
		id := uint8(i + 1)
		c, k, err := pki.IssueNodeCert(caPEM, caKeyPEM, id, fmt.Sprintf("n%d", id), 24*time.Hour)
		if err != nil {
			t.Fatalf("IssueNodeCert(%d): %v", id, err)
		}
		creds[i] = cred{c: c, k: k}
		nodes = append(nodes, pce.NodeSpec{
			NodeID:   id,
			Name:     fmt.Sprintf("n%d", id),
			Role:     control.RoleOversea,
			Endpoint: fmt.Sprintf("203.0.113.%d:9444", id),
			Prefixes: []string{fmt.Sprintf("10.200.%d.0/24", id)},
		})
	}
	var links []pce.LinkSpec
	for i := range numAgents {
		links = append(links, pce.LinkSpec{Dialer: uint8(i + 1), Listener: uint8((i+1)%numAgents + 1)})
	}

	srv, err := NewServer(ServerOptions{
		ListenAddr:   "127.0.0.1:0",
		CAPEM:        caPEM,
		CertPEM:      ctrlCert,
		KeyPEM:       ctrlKey,
		Warmup:       100 * time.Millisecond,
		Policy:       pce.DefaultPolicy(),
		Nodes:        nodes,
		AllowedLinks: links,
		Logger:       slog.New(slog.NewTextHandler(io.Discard, nil)),
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	srv.Start()
	defer srv.Close()

	addr := srv.ListenAddr().String()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	var wg sync.WaitGroup
	var errCount atomic.Int64
	var peerSyncTotal atomic.Int64
	var finishedReg atomic.Int64

	for i := range numAgents {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			regDone := false
			markRegDone := func() {
				if !regDone {
					regDone = true
					finishedReg.Add(1)
				}
			}
			defer markRegDone()

			id := uint8(idx + 1)
			tlsCfg, err := pki.LoadClientTLSConfig(caPEM, creds[idx].c, creds[idx].k, pki.ControllerDNSName, pki.ControlALPN)
			if err != nil {
				t.Errorf("agent %d TLS: %v", id, err)
				errCount.Add(1)
				return
			}
			conn, err := quic.DialAddr(ctx, addr, tlsCfg, &quic.Config{KeepAlivePeriod: 10 * time.Second, MaxIdleTimeout: 30 * time.Second})
			if err != nil {
				t.Errorf("agent %d dial: %v", id, err)
				errCount.Add(1)
				return
			}
			defer conn.CloseWithError(0, "done")
			stream, err := conn.OpenStreamSync(ctx)
			if err != nil {
				t.Errorf("agent %d open stream: %v", id, err)
				errCount.Add(1)
				return
			}
			if err := control.WriteMessage(stream, control.MsgRegister, control.RegisterReq{
				NodeID:   id,
				Name:     fmt.Sprintf("n%d", id),
				Role:     control.RoleOversea,
				Endpoint: fmt.Sprintf("203.0.113.%d:9444", id),
				Prefixes: []string{fmt.Sprintf("10.200.%d.0/24", id)},
			}); err != nil {
				t.Errorf("agent %d write register: %v", id, err)
				errCount.Add(1)
				return
			}
			// The VERY FIRST message on the control stream MUST be MsgRegisterResp.
			env, err := control.ReadEnvelope(stream)
			if err != nil || env.Type != control.MsgRegisterResp {
				t.Errorf("agent %d expected register_resp first, got type=%q err=%v", id, env.Type, err)
				errCount.Add(1)
				return
			}
			markRegDone()
			done := make(chan struct{})
			go func() {
				<-ctx.Done()
				_ = stream.Close()
				close(done)
			}()
			for {
				env, err := control.ReadEnvelope(stream)
				if err != nil {
					<-done
					return
				}
				if env.Type == control.MsgPeerSync {
					peerSyncTotal.Add(1)
				}
			}
		}(i)
	}

	deadline := time.Now().Add(10 * time.Second)
	for finishedReg.Load() < numAgents && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if got := finishedReg.Load(); got < numAgents {
		t.Fatalf("timed out waiting for agents to register: %d/%d completed", got, numAgents)
	}
	time.Sleep(100 * time.Millisecond)
	cancel()
	wg.Wait()

	if errCount.Load() > 0 {
		t.Fatalf("encountered %d registration errors", errCount.Load())
	}
	if got := peerSyncTotal.Load(); got > 0 {
		t.Fatalf("expected 0 redundant PeerSync pushes when static peer list did not change, got %d", got)
	}
}

func TestControllerSecurityHardening(t *testing.T) {
	caPEM, caKeyPEM, err := pki.GenerateCA("Test Sec CA", 24*time.Hour)
	if err != nil {
		t.Fatalf("GenerateCA: %v", err)
	}
	ctrlCert, ctrlKey, err := pki.IssueControllerCert(caPEM, caKeyPEM, []string{pki.ControllerDNSName}, []netip.Addr{netip.MustParseAddr("127.0.0.1")}, 24*time.Hour)
	if err != nil {
		t.Fatalf("IssueControllerCert: %v", err)
	}
	c1, k1, _ := pki.IssueNodeCert(caPEM, caKeyPEM, 1, "n1", 24*time.Hour)
	c2, k2, _ := pki.IssueNodeCert(caPEM, caKeyPEM, 2, "n2", 24*time.Hour)
	cRev, kRev, _ := pki.IssueNodeCert(caPEM, caKeyPEM, 3, "n3", 24*time.Hour)
	cRogue, kRogue, _ := pki.IssueNodeCert(caPEM, caKeyPEM, 99, "rogue", 24*time.Hour)

	_, leafRev, _, err := pki.LoadIdentity(caPEM, cRev, kRev)
	if err != nil {
		t.Fatalf("LoadIdentity rev: %v", err)
	}
	revSerial := pki.FormatSerial(leafRev.SerialNumber)

	const apiToken = "super-secret-test-token-123456"
	srv, err := NewServer(ServerOptions{
		ListenAddr:     "127.0.0.1:0",
		HTTPAddr:       "127.0.0.1:0",
		HTTPAuthToken:  apiToken,
		CAPEM:          caPEM,
		CertPEM:        ctrlCert,
		KeyPEM:         ctrlKey,
		RevokedSerials: []string{revSerial},
		Warmup:         50 * time.Millisecond,
		Policy:         pce.DefaultPolicy(),
		Nodes: []pce.NodeSpec{
			{NodeID: 1, Name: "n1", Role: control.RoleOversea, Endpoint: "203.0.113.1:9444", Prefixes: []string{"10.200.1.0/24"}},
			{NodeID: 2, Name: "n2", Role: control.RoleRelay, Endpoint: "203.0.113.2:9444"},
			{NodeID: 3, Name: "n3", Role: control.RoleOversea, Endpoint: "203.0.113.3:9444", Prefixes: []string{"10.200.3.0/24"}},
		},
		AllowedLinks: []pce.LinkSpec{
			{Dialer: 2, Listener: 1},
			{Dialer: 2, Listener: 3},
		},
		Logger: slog.New(slog.NewTextHandler(io.Discard, nil)),
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	srv.Start()
	defer srv.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	addr := srv.ListenAddr().String()

	dialAndRegister := func(cPEM, kPEM []byte, req control.RegisterReq) (*quic.Conn, *quic.Stream, control.RegisterResp, error) {
		tlsCfg, err := pki.LoadClientTLSConfig(caPEM, cPEM, kPEM, pki.ControllerDNSName, pki.ControlALPN)
		if err != nil {
			return nil, nil, control.RegisterResp{}, err
		}
		conn, err := quic.DialAddr(ctx, addr, tlsCfg, &quic.Config{KeepAlivePeriod: 10 * time.Second, MaxIdleTimeout: 30 * time.Second})
		if err != nil {
			return nil, nil, control.RegisterResp{}, err
		}
		stream, err := conn.OpenStreamSync(ctx)
		if err != nil {
			_ = conn.CloseWithError(0, "err")
			return nil, nil, control.RegisterResp{}, err
		}
		if err := control.WriteMessage(stream, control.MsgRegister, req); err != nil {
			_ = conn.CloseWithError(0, "err")
			return nil, nil, control.RegisterResp{}, err
		}
		env, err := control.ReadEnvelope(stream)
		if err != nil {
			_ = conn.CloseWithError(0, "err")
			return nil, nil, control.RegisterResp{}, err
		}
		resp, err := control.DecodePayload[control.RegisterResp](env)
		return conn, stream, resp, err
	}

	// 1. Revoked certificate rejected.
	if _, _, resp, err := dialAndRegister(cRev, kRev, control.RegisterReq{NodeID: 3, Name: "n3", Role: control.RoleOversea}); err == nil && resp.Accepted {
		t.Fatal("expected revoked certificate to be rejected")
	}

	// 2. Unconfigured node ID (99) rejected even with valid CA-signed cert.
	if conn, _, resp, err := dialAndRegister(cRogue, kRogue, control.RegisterReq{NodeID: 99, Name: "rogue", Role: control.RoleOversea}); err == nil {
		_ = conn.CloseWithError(0, "done")
		if resp.Accepted {
			t.Fatal("expected unconfigured node 99 to be rejected")
		}
	}

	// 3. Node 2 tries to hijack prefixes/role/endpoint on register -> must be ignored.
	conn2, stream2, resp2, err := dialAndRegister(c2, k2, control.RegisterReq{
		NodeID:   2,
		Name:     "hijack",
		Role:     control.RoleOversea,
		Endpoint: "198.51.100.99:9999",
		Prefixes: []string{"10.200.1.1/32"},
	})
	if err != nil || !resp2.Accepted {
		t.Fatalf("node 2 register failed: resp=%+v err=%v", resp2, err)
	}
	defer conn2.CloseWithError(0, "done")
	if len(resp2.RevokedSerials) != 1 || resp2.RevokedSerials[0] != revSerial {
		t.Fatalf("expected revoked_serials=[%s] in RegisterResp, got %v", revSerial, resp2.RevokedSerials)
	}
	for _, n := range srv.engine.SnapshotNodes() {
		if n.NodeID == 2 {
			if n.Role != control.RoleRelay || n.Endpoint != "203.0.113.2:9444" || len(n.Prefixes) != 0 || n.Name != "n2" {
				t.Fatalf("node 2 hijacked static config: %+v", n)
			}
		}
	}

	// 4. Node 2 tries cross-node MsgNodeDrain on node 1 -> must be rejected; self-drain on node 2 -> allowed.
	_ = control.WriteMessage(stream2, control.MsgNodeDrain, control.NodeDrain{NodeID: 1, Drain: true, Reason: "attack"})
	_ = control.WriteMessage(stream2, control.MsgNodeDrain, control.NodeDrain{NodeID: 2, Drain: true, Reason: "maint"})
	time.Sleep(100 * time.Millisecond)
	for _, n := range srv.engine.SnapshotNodes() {
		if n.NodeID == 1 && n.Drain {
			t.Fatal("cross-node MsgNodeDrain must not drain node 1")
		}
		if n.NodeID == 2 && !n.Drain {
			t.Fatal("expected self MsgNodeDrain to drain node 2")
		}
	}
	// Agent can clear its own auto-drain, but cannot clear a manual operator drain.
	_ = control.WriteMessage(stream2, control.MsgNodeDrain, control.NodeDrain{NodeID: 2, Drain: false, Reason: "back"})
	time.Sleep(100 * time.Millisecond)
	for _, n := range srv.engine.SnapshotNodes() {
		if n.NodeID == 2 && n.Drain {
			t.Fatal("expected self auto-undrain to clear node 2 auto-drain")
		}
	}
	srv.SetDrain(2, true, "operator hold")
	_ = control.WriteMessage(stream2, control.MsgNodeDrain, control.NodeDrain{NodeID: 2, Drain: false, Reason: "try override"})
	time.Sleep(100 * time.Millisecond)
	for _, n := range srv.engine.SnapshotNodes() {
		if n.NodeID == 2 && !n.Drain {
			t.Fatal("agent must not clear manual operator drain")
		}
	}
	_ = c1
	_ = k1

	// 5. HTTP API auth enforcement (/healthz remains 200).
	baseURL := "http://" + srv.HTTPAddr().String()
	healthResp, err := http.Get(baseURL + "/healthz")
	if err != nil || healthResp.StatusCode != http.StatusOK {
		t.Fatalf("expected /healthz 200, got resp=%v err=%v", healthResp, err)
	}
	healthResp.Body.Close()

	unauthResp, err := http.Get(baseURL + "/api/topology")
	if err != nil || unauthResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected unauthenticated /api/topology 401, got resp=%v err=%v", unauthResp, err)
	}
	unauthResp.Body.Close()

	req, _ := http.NewRequest(http.MethodGet, baseURL+"/api/topology", nil)
	req.Header.Set("Authorization", "Bearer "+apiToken)
	authResp, err := http.DefaultClient.Do(req)
	if err != nil || authResp.StatusCode != http.StatusOK {
		t.Fatalf("expected authenticated /api/topology 200, got resp=%v err=%v", authResp, err)
	}
	var topoBody map[string]any
	if err := json.UnmarshalRead(authResp.Body, &topoBody); err != nil {
		t.Fatalf("decode /api/topology: %v", err)
	}
	authResp.Body.Close()
	for _, field := range []string{"controller_version", "controller_started_at", "pushed_epochs", "agent_meta", "policy"} {
		if _, ok := topoBody[field]; !ok {
			t.Fatalf("expected enriched field %q in /api/topology", field)
		}
	}

	// 6. Embedded dashboard serves HTML on / with strict CSP, and /api/history enforces auth & validation.
	dashResp, err := http.Get(baseURL + "/")
	if err != nil || dashResp.StatusCode != http.StatusOK {
		t.Fatalf("expected dashboard GET / 200, got resp=%v err=%v", dashResp, err)
	}
	if csp := dashResp.Header.Get("Content-Security-Policy"); csp == "" {
		t.Fatal("expected Content-Security-Policy header on dashboard /")
	}
	dashResp.Body.Close()

	histUnauth, err := http.Get(baseURL + "/api/history")
	if err != nil || histUnauth.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected unauthenticated /api/history 401, got resp=%v err=%v", histUnauth, err)
	}
	histUnauth.Body.Close()

	badHistReq, _ := http.NewRequest(http.MethodGet, baseURL+"/api/history?pair=bad", nil)
	badHistReq.Header.Set("Authorization", "Bearer "+apiToken)
	badHistResp, err := http.DefaultClient.Do(badHistReq)
	if err != nil || badHistResp.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected invalid pair /api/history 400, got resp=%v err=%v", badHistResp, err)
	}
	badHistResp.Body.Close()

	histReq, _ := http.NewRequest(http.MethodGet, baseURL+"/api/history?window=300&pair=1-2", nil)
	histReq.Header.Set("Authorization", "Bearer "+apiToken)
	histResp, err := http.DefaultClient.Do(histReq)
	if err != nil || histResp.StatusCode != http.StatusOK {
		t.Fatalf("expected authenticated /api/history 200, got resp=%v err=%v", histResp, err)
	}
	histResp.Body.Close()
}

func TestControllerHotReload(t *testing.T) {
	caPEM, caKeyPEM, err := pki.GenerateCA("Test CA", 24*time.Hour)
	if err != nil {
		t.Fatalf("GenerateCA: %v", err)
	}
	ctrlCert1, ctrlKey1, err := pki.IssueControllerCert(caPEM, caKeyPEM, nil, []netip.Addr{netip.MustParseAddr("127.0.0.1")}, 24*time.Hour)
	if err != nil {
		t.Fatalf("IssueControllerCert 1: %v", err)
	}
	ctrlCert2, ctrlKey2, err := pki.IssueControllerCert(caPEM, caKeyPEM, nil, []netip.Addr{netip.MustParseAddr("127.0.0.1")}, 24*time.Hour)
	if err != nil {
		t.Fatalf("IssueControllerCert 2: %v", err)
	}
	c1, k1, err := pki.IssueNodeCert(caPEM, caKeyPEM, 1, "n1", 24*time.Hour)
	if err != nil {
		t.Fatalf("IssueNodeCert 1: %v", err)
	}
	c2, k2, err := pki.IssueNodeCert(caPEM, caKeyPEM, 2, "n2", 24*time.Hour)
	if err != nil {
		t.Fatalf("IssueNodeCert 2: %v", err)
	}
	c3, k3, err := pki.IssueNodeCert(caPEM, caKeyPEM, 3, "n3", 24*time.Hour)
	if err != nil {
		t.Fatalf("IssueNodeCert 3: %v", err)
	}

	tok1 := "token-one"
	tok2 := "token-two"
	srv, err := NewServer(ServerOptions{
		ListenAddr:    "127.0.0.1:0",
		HTTPAddr:      "127.0.0.1:0",
		HTTPAuthToken: tok1,
		CAPEM:         caPEM,
		CertPEM:       ctrlCert1,
		KeyPEM:        ctrlKey1,
		Warmup:        0,
		Nodes: []pce.NodeSpec{
			{NodeID: 1, Name: "n1", Role: control.RoleOversea, Endpoint: "203.0.113.1:9444"},
			{NodeID: 2, Name: "n2", Role: control.RoleOversea, Endpoint: "203.0.113.2:9444"},
			{NodeID: 3, Name: "n3", Role: control.RoleOversea, Endpoint: "203.0.113.3:9444"},
		},
		AllowedLinks: []pce.LinkSpec{
			{Dialer: 1, Listener: 2},
			{Dialer: 2, Listener: 3},
		},
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	srv.Start()
	defer srv.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	dialNode := func(id uint8, name string, certPEM, keyPEM []byte) (*quic.Conn, *quic.Stream, control.RegisterResp) {
		t.Helper()
		tlsCfg, err := pki.LoadClientTLSConfig(caPEM, certPEM, keyPEM, pki.ControllerDNSName, pki.ControlALPN)
		if err != nil {
			t.Fatalf("LoadClientTLSConfig node %d: %v", id, err)
		}
		conn, err := quic.DialAddr(ctx, srv.ListenAddr().String(), tlsCfg, &quic.Config{})
		if err != nil {
			t.Fatalf("DialAddr node %d: %v", id, err)
		}
		stream, err := conn.OpenStreamSync(ctx)
		if err != nil {
			t.Fatalf("OpenStreamSync node %d: %v", id, err)
		}
		if err := control.WriteMessage(stream, control.MsgRegister, control.RegisterReq{NodeID: id, Name: name, Role: control.RoleOversea}); err != nil {
			t.Fatalf("WriteMessage register node %d: %v", id, err)
		}
		env, err := control.ReadEnvelope(stream)
		if err != nil || env.Type != control.MsgRegisterResp {
			t.Fatalf("ReadEnvelope register_resp node %d: env=%+v err=%v", id, env, err)
		}
		resp, err := control.DecodePayload[control.RegisterResp](env)
		if err != nil || !resp.Accepted {
			t.Fatalf("register node %d rejected: resp=%+v err=%v", id, resp, err)
		}
		return conn, stream, resp
	}

	conn1, stream1, _ := dialNode(1, "n1", c1, k1)
	defer conn1.CloseWithError(0, "done")
	defer stream1.Close()

	conn2, stream2, _ := dialNode(2, "n2", c2, k2)
	defer conn2.CloseWithError(0, "done")
	defer stream2.Close()

	conn3, stream3, _ := dialNode(3, "n3", c3, k3)
	defer conn3.CloseWithError(0, "done")
	defer stream3.Close()

	// Record initial controller cert serial seen by node 1.
	serial1 := pki.FormatSerial(conn1.ConnectionState().TLS.PeerCertificates[0].SerialNumber)

	// Invalid reload (bad path policy) must fail without disconnecting anyone.
	if _, err := srv.Reload(ReloadOptions{
		Nodes:        []pce.NodeSpec{{NodeID: 1, Name: "n1", Role: control.RoleOversea}},
		PathPolicies: []pce.PathPolicy{{SrcNode: 1, DstNode: 2, Via: []uint8{1}}},
	}); err == nil {
		t.Fatal("expected invalid Reload to return error")
	}

	// Revoke node 2's cert, remove node 3, swap controller TLS cert & HTTP auth token.
	_, leaf2, _, err := pki.LoadIdentity(caPEM, c2, k2)
	if err != nil {
		t.Fatalf("LoadIdentity node 2: %v", err)
	}
	revSerial2 := pki.FormatSerial(leaf2.SerialNumber)
	srv.SetReloadFunc(func() (ReloadResult, error) {
		return srv.Reload(ReloadOptions{
			CAPEM:          caPEM,
			CertPEM:        ctrlCert2,
			KeyPEM:         ctrlKey2,
			HTTPAuthToken:  &tok2,
			RevokedSerials: []string{revSerial2},
			Nodes: []pce.NodeSpec{
				{NodeID: 1, Name: "n1", Role: control.RoleOversea, Endpoint: "203.0.113.1:9444"},
				{NodeID: 2, Name: "n2", Role: control.RoleOversea, Endpoint: "203.0.113.2:9444"},
			},
			AllowedLinks: []pce.LinkSpec{{Dialer: 1, Listener: 2}},
		})
	})

	baseURL := "http://" + srv.HTTPAddr().String()
	req, _ := http.NewRequest(http.MethodPost, baseURL+"/api/reload", nil)
	req.Header.Set("Authorization", "Bearer "+tok1)
	resp, err := http.DefaultClient.Do(req)
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("POST /api/reload expected 200, got resp=%v err=%v", resp, err)
	}
	var res ReloadResult
	if err := json.UnmarshalRead(resp.Body, &res); err != nil {
		t.Fatalf("decode ReloadResult: %v", err)
	}
	resp.Body.Close()
	if !res.TLSUpdated || len(res.RemovedNodes) != 1 || res.RemovedNodes[0] != 3 || len(res.RevokedSessions) != 1 || res.RevokedSessions[0] != 2 {
		t.Fatalf("unexpected ReloadResult: %+v", res)
	}

	// Wait for node 2 (revoked) and node 3 (removed) sessions to close while node 1 stays alive.
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		srv.mu.RLock()
		_, has1 := srv.sessions[1]
		_, has2 := srv.sessions[2]
		_, has3 := srv.sessions[3]
		srv.mu.RUnlock()
		if has1 && !has2 && !has3 {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	srv.mu.RLock()
	_, has1 := srv.sessions[1]
	_, has2 := srv.sessions[2]
	_, has3 := srv.sessions[3]
	srv.mu.RUnlock()
	if !has1 || has2 || has3 {
		t.Fatalf("expected sessions={1}, got has1=%v has2=%v has3=%v", has1, has2, has3)
	}

	// Old token rejected, new token accepted.
	oldReq, _ := http.NewRequest(http.MethodGet, baseURL+"/api/topology", nil)
	oldReq.Header.Set("Authorization", "Bearer "+tok1)
	oldResp, err := http.DefaultClient.Do(oldReq)
	if err != nil || oldResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected old token 401, got resp=%v err=%v", oldResp, err)
	}
	oldResp.Body.Close()

	newReq, _ := http.NewRequest(http.MethodGet, baseURL+"/api/topology", nil)
	newReq.Header.Set("Authorization", "Bearer "+tok2)
	newResp, err := http.DefaultClient.Do(newReq)
	if err != nil || newResp.StatusCode != http.StatusOK {
		t.Fatalf("expected new token 200, got resp=%v err=%v", newResp, err)
	}
	newResp.Body.Close()

	// Verify node 1 receives PeerSync carrying the updated revoked serial.
	gotCRL := false
	_ = stream1.SetReadDeadline(time.Now().Add(3 * time.Second))
	for !gotCRL {
		env, err := control.ReadEnvelope(stream1)
		if err != nil {
			t.Fatalf("waiting for PeerSync on node 1: %v", err)
		}
		if env.Type != control.MsgPeerSync {
			continue
		}
		ps, err := control.DecodePayload[control.PeerSync](env)
		if err != nil {
			continue
		}
		if len(ps.RevokedSerials) == 1 && ps.RevokedSerials[0] == revSerial2 {
			gotCRL = true
		}
	}

	// Verify new TLS connection presents the rotated controller cert (serial2 != serial1).
	tlsCfg, err := pki.LoadClientTLSConfig(caPEM, c1, k1, pki.ControllerDNSName, pki.ControlALPN)
	if err != nil {
		t.Fatalf("LoadClientTLSConfig rotated: %v", err)
	}
	connNew, err := quic.DialAddr(ctx, srv.ListenAddr().String(), tlsCfg, &quic.Config{})
	if err != nil {
		t.Fatalf("DialAddr rotated: %v", err)
	}
	defer connNew.CloseWithError(0, "done")
	serial2 := pki.FormatSerial(connNew.ConnectionState().TLS.PeerCertificates[0].SerialNumber)
	if serial2 == serial1 {
		t.Fatalf("expected rotated controller cert serial != %s", serial1)
	}
}
