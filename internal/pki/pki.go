// Package pki manages ML-DSA-65 (FIPS 204) root CA, node/controller certificates,
// and hybrid post-quantum mTLS configs (SecP384r1MLKEM1024).
package pki

import (
	"crypto/mldsa"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"time"
)

const (
	NodeURIPrefix     = "spiffe://quiver/node/"
	ControllerURI     = "spiffe://quiver/controller"
	ControllerDNSName = "controller.quiver.internal"
	DataALPN          = "quiver-v2"
	ControlALPN       = "quiver-ctrl-v1"
	ClusterALPN       = "quiver-ha-v1"
	DefaultCAValidity = 10 * 365 * 24 * time.Hour
	DefaultCertValid  = 365 * 24 * time.Hour
)

var (
	ErrInvalidPEM     = errors.New("pki: invalid PEM block")
	ErrNodeIDNotFound = errors.New("pki: node ID URI SAN not found")
	ErrInvalidNodeID  = errors.New("pki: invalid node ID")
)

func randomSerial() (*big.Int, error) {
	limit := new(big.Int).Lsh(big.NewInt(1), 128)
	return rand.Int(rand.Reader, limit)
}

// NodeDNSName returns the canonical DNS SAN for a node ID.
func NodeDNSName(nodeID uint8) string {
	return fmt.Sprintf("node-%d.quiver.internal", nodeID)
}

// NodeURI returns the canonical SPIFFE URI SAN for a node ID.
func NodeURI(nodeID uint8) string {
	return NodeURIPrefix + strconv.Itoa(int(nodeID))
}

// GenerateCA creates a self-signed ML-DSA-65 (FIPS 204) certificate authority.
func GenerateCA(org string, validFor time.Duration) (certPEM, keyPEM []byte, err error) {
	if org == "" {
		org = "Quiver Overlay CA"
	}
	if validFor <= 0 {
		validFor = DefaultCAValidity
	}
	priv, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		return nil, nil, err
	}
	serial, err := randomSerial()
	if err != nil {
		return nil, nil, err
	}
	now := time.Now().Add(-5 * time.Minute)
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{Organization: []string{org}, CommonName: org},
		NotBefore:             now,
		NotAfter:              now.Add(validFor),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign | x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLenZero:        true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, priv.Public(), priv)
	if err != nil {
		return nil, nil, err
	}
	return encodeCertKeyPEM(der, priv)
}

func parseCA(caCertPEM, caKeyPEM []byte) (*x509.Certificate, *mldsa.PrivateKey, error) {
	cb, _ := pem.Decode(caCertPEM)
	if cb == nil || cb.Type != "CERTIFICATE" {
		return nil, nil, fmt.Errorf("%w: CA certificate", ErrInvalidPEM)
	}
	caCert, err := x509.ParseCertificate(cb.Bytes)
	if err != nil {
		return nil, nil, err
	}
	kb, _ := pem.Decode(caKeyPEM)
	if kb == nil {
		return nil, nil, fmt.Errorf("%w: CA private key", ErrInvalidPEM)
	}
	keyAny, err := x509.ParsePKCS8PrivateKey(kb.Bytes)
	if err != nil {
		return nil, nil, err
	}
	caKey, ok := keyAny.(*mldsa.PrivateKey)
	if !ok {
		return nil, nil, errors.New("pki: CA key must be ML-DSA-65")
	}
	return caCert, caKey, nil
}

// IssueNodeCert signs an ML-DSA-65 mTLS certificate binding nodeID into its URI and DNS SANs.
func IssueNodeCert(caCertPEM, caKeyPEM []byte, nodeID uint8, name string, validFor time.Duration) (certPEM, keyPEM []byte, err error) {
	if nodeID == 0 || nodeID == 255 {
		return nil, nil, fmt.Errorf("%w: %d (must be 1..254)", ErrInvalidNodeID, nodeID)
	}
	if validFor <= 0 {
		validFor = DefaultCertValid
	}
	caCert, caKey, err := parseCA(caCertPEM, caKeyPEM)
	if err != nil {
		return nil, nil, err
	}
	priv, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		return nil, nil, err
	}
	serial, err := randomSerial()
	if err != nil {
		return nil, nil, err
	}
	uri, err := url.Parse(NodeURI(nodeID))
	if err != nil {
		return nil, nil, err
	}
	canonicalDNS := NodeDNSName(nodeID)
	dnsNames := []string{canonicalDNS}
	if name != "" && name != canonicalDNS {
		dnsNames = append(dnsNames, name)
	}
	cn := name
	if cn == "" {
		cn = canonicalDNS
	}
	now := time.Now().Add(-5 * time.Minute)
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: cn},
		NotBefore:    now,
		NotAfter:     now.Add(validFor),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth, x509.ExtKeyUsageServerAuth},
		DNSNames:     dnsNames,
		URIs:         []*url.URL{uri},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, caCert, priv.Public(), caKey)
	if err != nil {
		return nil, nil, err
	}
	return encodeCertKeyPEM(der, priv)
}

// IssueControllerCert signs an ML-DSA-65 mTLS certificate for the Quiver controller.
func IssueControllerCert(caCertPEM, caKeyPEM []byte, dnsNames []string, ipAddrs []netip.Addr, validFor time.Duration) (certPEM, keyPEM []byte, err error) {
	if validFor <= 0 {
		validFor = DefaultCertValid
	}
	caCert, caKey, err := parseCA(caCertPEM, caKeyPEM)
	if err != nil {
		return nil, nil, err
	}
	priv, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		return nil, nil, err
	}
	serial, err := randomSerial()
	if err != nil {
		return nil, nil, err
	}
	uri, err := url.Parse(ControllerURI)
	if err != nil {
		return nil, nil, err
	}
	seenDNS := map[string]bool{ControllerDNSName: true}
	allDNS := []string{ControllerDNSName}
	for _, d := range dnsNames {
		if d != "" && !seenDNS[d] {
			seenDNS[d] = true
			allDNS = append(allDNS, d)
		}
	}
	ips := make([]net.IP, 0, len(ipAddrs))
	for _, addr := range ipAddrs {
		if addr.IsValid() {
			ips = append(ips, net.IP(addr.AsSlice()))
		}
	}
	now := time.Now().Add(-5 * time.Minute)
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: ControllerDNSName},
		NotBefore:    now,
		NotAfter:     now.Add(validFor),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
		DNSNames:     allDNS,
		IPAddresses:  ips,
		URIs:         []*url.URL{uri},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, caCert, priv.Public(), caKey)
	if err != nil {
		return nil, nil, err
	}
	return encodeCertKeyPEM(der, priv)
}

func encodeCertKeyPEM(certDER []byte, priv *mldsa.PrivateKey) (certPEM, keyPEM []byte, err error) {
	keyDER, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return nil, nil, err
	}
	certPEM = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certDER})
	keyPEM = pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
	return certPEM, keyPEM, nil
}

// ExtractNodeID returns the node ID bound in the certificate's SPIFFE URI SAN.
func ExtractNodeID(cert *x509.Certificate) (uint8, error) {
	if cert == nil {
		return 0, ErrNodeIDNotFound
	}
	for _, u := range cert.URIs {
		if raw, ok := strings.CutPrefix(u.String(), NodeURIPrefix); ok {
			v, err := strconv.ParseUint(raw, 10, 8)
			if err != nil || v == 0 || v == 255 {
				return 0, fmt.Errorf("%w: %q", ErrInvalidNodeID, u.String())
			}
			return uint8(v), nil
		}
	}
	return 0, ErrNodeIDNotFound
}

// IsControllerCert reports whether cert carries the controller SPIFFE URI SAN.
func IsControllerCert(cert *x509.Certificate) bool {
	if cert == nil {
		return false
	}
	for _, u := range cert.URIs {
		if u.String() == ControllerURI {
			return true
		}
	}
	return false
}

// FormatSerial formats a certificate serial number as canonical lowercase hex.
func FormatSerial(s *big.Int) string {
	if s == nil {
		return ""
	}
	return s.Text(16)
}

// ParseSerialSet normalizes a list of hex certificate serial numbers (accepting
// optional 0x prefixes, colons, dashes, and mixed case) into a lookup set.
func ParseSerialSet(serials []string) (map[string]struct{}, error) {
	if len(serials) == 0 {
		return nil, nil
	}
	out := make(map[string]struct{}, len(serials))
	for _, raw := range serials {
		s := strings.TrimSpace(raw)
		if s == "" {
			continue
		}
		s = strings.TrimPrefix(s, "0x")
		s = strings.TrimPrefix(s, "0X")
		s = strings.ReplaceAll(s, ":", "")
		s = strings.ReplaceAll(s, "-", "")
		if s == "" {
			return nil, fmt.Errorf("pki: invalid certificate serial %q", raw)
		}
		bi, ok := new(big.Int).SetString(s, 16)
		if !ok || bi.Sign() < 0 {
			return nil, fmt.Errorf("pki: invalid certificate serial %q", raw)
		}
		out[FormatSerial(bi)] = struct{}{}
	}
	return out, nil
}

// IsSerialRevoked reports whether cert's serial number appears in revoked.
func IsSerialRevoked(cert *x509.Certificate, revoked map[string]struct{}) bool {
	if cert == nil || len(revoked) == 0 {
		return false
	}
	_, hit := revoked[FormatSerial(cert.SerialNumber)]
	return hit
}

func buildCertPool(caPEM []byte) (*x509.CertPool, error) {
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(caPEM) {
		return nil, fmt.Errorf("%w: failed to parse CA pool", ErrInvalidPEM)
	}
	return pool, nil
}

// LoadIdentity parses a CA pool, leaf certificate, and matching ML-DSA-65 private key
// for direct use in Quiver's post-quantum AEAD-over-UDP data plane.
func LoadIdentity(caPEM, certPEM, keyPEM []byte) (*x509.CertPool, *x509.Certificate, *mldsa.PrivateKey, error) {
	pool, err := buildCertPool(caPEM)
	if err != nil {
		return nil, nil, nil, err
	}
	cb, _ := pem.Decode(certPEM)
	if cb == nil || cb.Type != "CERTIFICATE" {
		return nil, nil, nil, fmt.Errorf("%w: leaf certificate", ErrInvalidPEM)
	}
	cert, err := x509.ParseCertificate(cb.Bytes)
	if err != nil {
		return nil, nil, nil, err
	}
	kb, _ := pem.Decode(keyPEM)
	if kb == nil {
		return nil, nil, nil, fmt.Errorf("%w: leaf private key", ErrInvalidPEM)
	}
	keyAny, err := x509.ParsePKCS8PrivateKey(kb.Bytes)
	if err != nil {
		return nil, nil, nil, err
	}
	priv, ok := keyAny.(*mldsa.PrivateKey)
	if !ok {
		return nil, nil, nil, errors.New("pki: node private key must be ML-DSA-65")
	}
	if !priv.PublicKey().Equal(cert.PublicKey) {
		return nil, nil, nil, errors.New("pki: private key does not match certificate public key")
	}
	return pool, cert, priv, nil
}

// VerifyPeerCert verifies a DER-encoded peer certificate against caPool, extracts its NodeID,
// optionally checks expectedNodeID (>0), and returns its ML-DSA-65 public key.
func VerifyPeerCert(caPool *x509.CertPool, certDER []byte, expectedNodeID uint8) (*x509.Certificate, *mldsa.PublicKey, uint8, error) {
	cert, err := x509.ParseCertificate(certDER)
	if err != nil {
		return nil, nil, 0, fmt.Errorf("pki: parse peer cert: %w", err)
	}
	if _, err := cert.Verify(x509.VerifyOptions{
		Roots:     caPool,
		KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}); err != nil {
		return nil, nil, 0, fmt.Errorf("pki: verify peer cert: %w", err)
	}
	nodeID, err := ExtractNodeID(cert)
	if err != nil {
		return nil, nil, 0, err
	}
	if expectedNodeID != 0 && nodeID != expectedNodeID {
		return nil, nil, 0, fmt.Errorf("pki: peer cert node_id=%d does not match expected %d", nodeID, expectedNodeID)
	}
	pub, ok := cert.PublicKey.(*mldsa.PublicKey)
	if !ok {
		return nil, nil, 0, errors.New("pki: peer cert public key must be ML-DSA-65")
	}
	return cert, pub, nodeID, nil
}

// LoadServerTLSConfig creates a TLS 1.3 mTLS server config using hybrid PQ key exchange (SecP384r1MLKEM1024).
func LoadServerTLSConfig(caPEM, certPEM, keyPEM []byte, alpn string) (*tls.Config, error) {
	pool, err := buildCertPool(caPEM)
	if err != nil {
		return nil, err
	}
	cert, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return nil, err
	}
	return &tls.Config{
		MinVersion:       tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{tls.SecP384r1MLKEM1024},
		Certificates:     []tls.Certificate{cert},
		ClientCAs:        pool,
		ClientAuth:       tls.RequireAndVerifyClientCert,
		NextProtos:       []string{alpn},
	}, nil
}

// DynamicServerTLS holds hot-reloadable server certificate and client CA pool
// for TLS 1.3 mTLS listeners (hybrid PQ SecP384r1MLKEM1024).
type DynamicServerTLS struct {
	cert   atomic.Pointer[tls.Certificate]
	caPool atomic.Pointer[x509.CertPool]
	base   *tls.Config
}

// NewDynamicServerTLS constructs a DynamicServerTLS configured with the given ALPN protocols.
func NewDynamicServerTLS(caPEM, certPEM, keyPEM []byte, nextProtos ...string) (*DynamicServerTLS, error) {
	pool, err := buildCertPool(caPEM)
	if err != nil {
		return nil, err
	}
	cert, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return nil, err
	}
	d := &DynamicServerTLS{}
	d.cert.Store(&cert)
	d.caPool.Store(pool)
	d.base = &tls.Config{
		MinVersion:       tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{tls.SecP384r1MLKEM1024},
		ClientAuth:       tls.RequireAndVerifyClientCert,
		NextProtos:       append([]string(nil), nextProtos...),
		GetConfigForClient: func(_ *tls.ClientHelloInfo) (*tls.Config, error) {
			return d.currentConfig(), nil
		},
	}
	return d, nil
}

// TLSConfig returns the *tls.Config to pass to a TLS/QUIC listener.
func (d *DynamicServerTLS) TLSConfig() *tls.Config {
	return d.base
}

func (d *DynamicServerTLS) currentConfig() *tls.Config {
	c := d.base.Clone()
	c.GetConfigForClient = nil
	c.Certificates = []tls.Certificate{*d.cert.Load()}
	c.ClientCAs = d.caPool.Load()
	return c
}

// Update validates and atomically swaps the CA pool and server leaf certificate.
func (d *DynamicServerTLS) Update(caPEM, certPEM, keyPEM []byte) error {
	pool, err := buildCertPool(caPEM)
	if err != nil {
		return err
	}
	cert, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return err
	}
	d.cert.Store(&cert)
	d.caPool.Store(pool)
	return nil
}

// LoadClientTLSConfig creates a TLS 1.3 mTLS client config using hybrid PQ key exchange (SecP384r1MLKEM1024).
// When alpn is ControlALPN or ClusterALPN, it additionally pins the server leaf certificate to the controller SPIFFE URI SAN.
func LoadClientTLSConfig(caPEM, certPEM, keyPEM []byte, serverName, alpn string) (*tls.Config, error) {
	pool, err := buildCertPool(caPEM)
	if err != nil {
		return nil, err
	}
	cert, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return nil, err
	}
	cfg := &tls.Config{
		MinVersion:       tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{tls.SecP384r1MLKEM1024},
		Certificates:     []tls.Certificate{cert},
		RootCAs:          pool,
		ServerName:       serverName,
		NextProtos:       []string{alpn},
	}
	if alpn == ControlALPN || alpn == ClusterALPN {
		cfg.VerifyPeerCertificate = func(_ [][]byte, verifiedChains [][]*x509.Certificate) error {
			if len(verifiedChains) == 0 || len(verifiedChains[0]) == 0 || !IsControllerCert(verifiedChains[0][0]) {
				return errors.New("pki: peer certificate is not a controller certificate")
			}
			return nil
		}
	}
	return cfg, nil
}

// SavePEM writes certPEM (0644) and keyPEM (0600), creating parent directories as needed.
func SavePEM(certPath string, certPEM []byte, keyPath string, keyPEM []byte) error {
	if certPath != "" {
		if err := os.MkdirAll(filepath.Dir(certPath), 0o755); err != nil {
			return err
		}
		if err := os.WriteFile(certPath, certPEM, 0o644); err != nil {
			return err
		}
	}
	if keyPath != "" {
		if err := os.MkdirAll(filepath.Dir(keyPath), 0o755); err != nil {
			return err
		}
		if err := os.WriteFile(keyPath, keyPEM, 0o600); err != nil {
			return err
		}
	}
	return nil
}

// LoadPEM reads certPath and keyPath from disk.
func LoadPEM(certPath, keyPath string) (certPEM, keyPEM []byte, err error) {
	certPEM, err = os.ReadFile(certPath)
	if err != nil {
		return nil, nil, err
	}
	keyPEM, err = os.ReadFile(keyPath)
	if err != nil {
		return nil, nil, err
	}
	return certPEM, keyPEM, nil
}
