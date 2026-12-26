package pki

import (
	"crypto/x509"
	"encoding/pem"
	"net/netip"
	"testing"
)

func parseCert(t *testing.T, certPEM []byte) *x509.Certificate {
	t.Helper()
	b, _ := pem.Decode(certPEM)
	if b == nil {
		t.Fatal("failed to decode PEM")
	}
	c, err := x509.ParseCertificate(b.Bytes)
	if err != nil {
		t.Fatalf("ParseCertificate: %v", err)
	}
	return c
}

func TestPKIIssueAndExtract(t *testing.T) {
	caCert, caKey, err := GenerateCA("Quiver Test CA", 0)
	if err != nil {
		t.Fatalf("GenerateCA: %v", err)
	}
	nCert, nKey, err := IssueNodeCert(caCert, caKey, 101, "relay-1", 0)
	if err != nil {
		t.Fatalf("IssueNodeCert: %v", err)
	}
	parsed := parseCert(t, nCert)
	id, err := ExtractNodeID(parsed)
	if err != nil || id != 101 {
		t.Fatalf("ExtractNodeID: id=%d err=%v", id, err)
	}
	if IsControllerCert(parsed) {
		t.Fatal("node cert must not match controller cert")
	}

	cCert, cKey, err := IssueControllerCert(caCert, caKey, []string{"localhost"}, []netip.Addr{netip.MustParseAddr("127.0.0.1")}, 0)
	if err != nil {
		t.Fatalf("IssueControllerCert: %v", err)
	}
	if !IsControllerCert(parseCert(t, cCert)) {
		t.Fatal("expected controller cert URI SAN")
	}

	if _, err := LoadServerTLSConfig(caCert, cCert, cKey, ControlALPN); err != nil {
		t.Fatalf("LoadServerTLSConfig: %v", err)
	}
	if _, err := LoadClientTLSConfig(caCert, nCert, nKey, ControllerDNSName, ControlALPN); err != nil {
		t.Fatalf("LoadClientTLSConfig: %v", err)
	}
}
