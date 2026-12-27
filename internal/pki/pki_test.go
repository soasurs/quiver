package pki

import (
	"crypto/mldsa"
	"crypto/x509"
	"encoding/pem"
	"net/netip"
	"strings"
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

func TestSerialSetAndControllerPinning(t *testing.T) {
	caCert, caKey, err := GenerateCA("Quiver Pin Test CA", 0)
	if err != nil {
		t.Fatalf("GenerateCA: %v", err)
	}
	nCert, nKey, err := IssueNodeCert(caCert, caKey, 7, ControllerDNSName, 0)
	if err != nil {
		t.Fatalf("IssueNodeCert: %v", err)
	}
	cCert, _, err := IssueControllerCert(caCert, caKey, nil, nil, 0)
	if err != nil {
		t.Fatalf("IssueControllerCert: %v", err)
	}
	parsedNode := parseCert(t, nCert)
	parsedCtrl := parseCert(t, cCert)

	// LoadClientTLSConfig with ControlALPN must reject a node cert even if it shares controller DNS name.
	cliCfg, err := LoadClientTLSConfig(caCert, nCert, nKey, ControllerDNSName, ControlALPN)
	if err != nil {
		t.Fatalf("LoadClientTLSConfig: %v", err)
	}
	if cliCfg.VerifyPeerCertificate == nil {
		t.Fatal("expected VerifyPeerCertificate to be set for ControlALPN")
	}
	if err := cliCfg.VerifyPeerCertificate(nil, [][]*x509.Certificate{{parsedNode}}); err == nil {
		t.Fatal("expected node cert without controller URI SAN to be rejected")
	}
	if err := cliCfg.VerifyPeerCertificate(nil, [][]*x509.Certificate{{parsedCtrl}}); err != nil {
		t.Fatalf("expected controller cert to be accepted, got %v", err)
	}

	// Non-control ALPN should not require controller URI SAN.
	dataCfg, err := LoadClientTLSConfig(caCert, nCert, nKey, NodeDNSName(7), DataALPN)
	if err != nil {
		t.Fatalf("LoadClientTLSConfig data: %v", err)
	}
	if dataCfg.VerifyPeerCertificate != nil {
		t.Fatal("did not expect controller pinning for DataALPN")
	}

	// Serial normalization across colon-separated, 0x-prefixed, and mixed-case formats.
	serialHex := FormatSerial(parsedNode.SerialNumber)
	colonSerial := strings.ToUpper("0x" + serialHex)
	if len(colonSerial) > 4 {
		colonSerial = colonSerial[:4] + ":" + colonSerial[4:]
	}
	set, err := ParseSerialSet([]string{colonSerial, "  "})
	if err != nil {
		t.Fatalf("ParseSerialSet: %v", err)
	}
	if !IsSerialRevoked(parsedNode, set) {
		t.Fatalf("expected node serial %s to be marked revoked", serialHex)
	}
	if IsSerialRevoked(parsedCtrl, set) {
		t.Fatal("controller serial must not match revoked node serial")
	}
	if _, err := ParseSerialSet([]string{"not-hex-xyz"}); err == nil {
		t.Fatal("expected invalid serial to fail parsing")
	}
}
