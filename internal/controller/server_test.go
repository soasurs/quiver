package controller

import (
	"testing"
	"time"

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
