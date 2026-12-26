package controller

import (
	"encoding/json/v2"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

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
