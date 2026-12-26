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

	for i := range numAgents {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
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

	time.Sleep(400 * time.Millisecond)
	cancel()
	wg.Wait()

	if errCount.Load() > 0 {
		t.Fatalf("encountered %d registration errors", errCount.Load())
	}
	if got := peerSyncTotal.Load(); got > 0 {
		t.Fatalf("expected 0 redundant PeerSync pushes when static peer list did not change, got %d", got)
	}
}
