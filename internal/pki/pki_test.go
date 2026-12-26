package pki

import (
	"crypto/mldsa"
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
	if parsedCA := parseCert(t, caCert); parsedCA.SignatureAlgorithm != x509.MLDSA65 {
		t.Fatalf("expected CA SignatureAlgorithm MLDSA65, got %v", parsedCA.SignatureAlgorithm)
	}

	nCert, nKey, err := IssueNodeCert(caCert, caKey, 101, "relay-1", 0)
	if err != nil {
		t.Fatalf("IssueNodeCert: %v", err)
	}
	parsed := parseCert(t, nCert)
	if parsed.SignatureAlgorithm != x509.MLDSA65 {
		t.Fatalf("expected node SignatureAlgorithm MLDSA65, got %v", parsed.SignatureAlgorithm)
	}
	if _, ok := parsed.PublicKey.(*mldsa.PublicKey); !ok {
		t.Fatalf("expected *mldsa.PublicKey, got %T", parsed.PublicKey)
	}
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
	parsedCtrl := parseCert(t, cCert)
	if parsedCtrl.SignatureAlgorithm != x509.MLDSA65 {
		t.Fatalf("expected controller SignatureAlgorithm MLDSA65, got %v", parsedCtrl.SignatureAlgorithm)
	}
	if !IsControllerCert(parsedCtrl) {
		t.Fatal("expected controller cert URI SAN")
	}

	if _, err := LoadServerTLSConfig(caCert, cCert, cKey, ControlALPN); err != nil {
		t.Fatalf("LoadServerTLSConfig: %v", err)
	}
	if _, err := LoadClientTLSConfig(caCert, nCert, nKey, ControllerDNSName, ControlALPN); err != nil {
		t.Fatalf("LoadClientTLSConfig: %v", err)
	}

	// Verify LoadIdentity and VerifyPeerCert.
	pool, leaf, priv, err := LoadIdentity(caCert, nCert, nKey)
	if err != nil {
		t.Fatalf("LoadIdentity: %v", err)
	}
	if priv == nil || leaf == nil {
		t.Fatal("expected non-nil identity")
	}
	if _, pub, gotID, err := VerifyPeerCert(pool, leaf.Raw, 101); err != nil || gotID != 101 || pub == nil {
		t.Fatalf("VerifyPeerCert valid failed: id=%d err=%v", gotID, err)
	}
	if _, _, _, err := VerifyPeerCert(pool, leaf.Raw, 102); err == nil {
		t.Fatal("VerifyPeerCert must reject mismatched expectedNodeID")
	}

	otherCA, _, err := GenerateCA("Other CA", 0)
	if err != nil {
		t.Fatalf("GenerateCA(other): %v", err)
	}
	otherPool, _, _, err := LoadIdentity(otherCA, nCert, nKey)
	if err != nil {
		t.Fatalf("LoadIdentity(other): %v", err)
	}
	if _, _, _, err := VerifyPeerCert(otherPool, leaf.Raw, 101); err == nil {
		t.Fatal("VerifyPeerCert must reject untrusted CA")
	}
}
