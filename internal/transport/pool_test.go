package transport

import (
	"bytes"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/soasurs/quiver/internal/control"
	"github.com/soasurs/quiver/internal/pki"
	"github.com/soasurs/quiver/internal/wire"
)

func TestPeerPoolDatagramAndProbe(t *testing.T) {
	caCert, caKey, err := pki.GenerateCA("Test", 0)
	if err != nil {
		t.Fatalf("GenerateCA: %v", err)
	}
	c1, k1, err := pki.IssueNodeCert(caCert, caKey, 1, "n1", 0)
	if err != nil {
		t.Fatalf("IssueNodeCert 1: %v", err)
	}
	c2, k2, err := pki.IssueNodeCert(caCert, caKey, 2, "n2", 0)
	if err != nil {
		t.Fatalf("IssueNodeCert 2: %v", err)
	}

	gotCh := make(chan []byte, 1)
	var p2Down atomic.Bool

	p1, err := NewPeerPool(Config{
		NodeID:        1,
		ListenAddr:    "127.0.0.1:0",
		CAPEM:         caCert,
		CertPEM:       c1,
		KeyPEM:        k1,
		ProbeInterval: 100 * time.Millisecond,
		ProbeTimeout:  150 * time.Millisecond,
		MissLimit:     3,
	})
	if err != nil {
		t.Fatalf("NewPeerPool p1: %v", err)
	}
	defer p1.Close()

	p2, err := NewPeerPool(Config{
		NodeID:        2,
		ListenAddr:    "127.0.0.1:0",
		CAPEM:         caCert,
		CertPEM:       c2,
		KeyPEM:        k2,
		ProbeInterval: 100 * time.Millisecond,
		ProbeTimeout:  150 * time.Millisecond,
		MissLimit:     3,
		OnData: func(from uint8, frame []byte) {
			if from == 1 {
				gotCh <- bytes.Clone(frame)
			}
		},
		OnLinkChange: func(peerID uint8, up bool) {
			if peerID == 1 && !up {
				p2Down.Store(true)
			}
		},
	})
	if err != nil {
		t.Fatalf("NewPeerPool p2: %v", err)
	}
	defer p2.Close()

	p1.Start()
	p2.Start()

	p2.SyncPeers([]control.PeerInfo{{NodeID: 1, Role: control.RoleRelay, Endpoint: p1.LocalAddr().String(), Dial: false}})
	p1.SyncPeers([]control.PeerInfo{{NodeID: 2, Role: control.RoleOversea, Endpoint: p2.LocalAddr().String(), Dial: true}})

	// Wait for session and at least one probe round.
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		ms := p1.SnapshotMetrics()
		if len(ms) == 1 && ms[0].Up && ms[0].RTTP50Ms > 0 {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if !p1.IsPeerUp(2) || !p2.IsPeerUp(1) {
		t.Fatalf("peers did not connect: p1->2=%v p2->1=%v", p1.IsPeerUp(2), p2.IsPeerUp(1))
	}

	payload := []byte("quiver-datagram-test")
	frame := make([]byte, wire.HeaderSize+len(payload))
	n, err := wire.EncodeDataFrame(frame, []uint8{2}, 0, payload)
	if err != nil {
		t.Fatalf("EncodeDataFrame: %v", err)
	}
	if err := p1.SendData(2, frame[:n]); err != nil {
		t.Fatalf("SendData: %v", err)
	}

	select {
	case recv := <-gotCh:
		if !bytes.Equal(recv[wire.HeaderSize:], payload) {
			t.Fatalf("payload mismatch: got %q", recv[wire.HeaderSize:])
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for datagram")
	}

	// Verify down detection when p1 closes.
	_ = p1.Close()
	downDeadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(downDeadline) && !p2Down.Load() {
		time.Sleep(25 * time.Millisecond)
	}
	if !p2Down.Load() {
		t.Fatal("expected p2 to detect p1 disconnect")
	}
}

func TestPeerPoolDualStackAndFailover(t *testing.T) {
	caCert, caKey, err := pki.GenerateCA("Test", 0)
	if err != nil {
		t.Fatalf("GenerateCA: %v", err)
	}
	c1, k1, err := pki.IssueNodeCert(caCert, caKey, 1, "n1", 0)
	if err != nil {
		t.Fatalf("IssueNodeCert 1: %v", err)
	}
	c2, k2, err := pki.IssueNodeCert(caCert, caKey, 2, "n2", 0)
	if err != nil {
		t.Fatalf("IssueNodeCert 2: %v", err)
	}

	gotCh := make(chan []byte, 4)

	p1, err := NewPeerPool(Config{
		NodeID:        1,
		ListenAddr:    "[::]:0",
		CAPEM:         caCert,
		CertPEM:       c1,
		KeyPEM:        k1,
		ProbeInterval: 80 * time.Millisecond,
		ProbeTimeout:  120 * time.Millisecond,
		MissLimit:     2,
	})
	if err != nil {
		t.Fatalf("NewPeerPool p1: %v", err)
	}
	defer p1.Close()

	p2, err := NewPeerPool(Config{
		NodeID:        2,
		ListenAddr:    "[::]:0",
		CAPEM:         caCert,
		CertPEM:       c2,
		KeyPEM:        k2,
		ProbeInterval: 80 * time.Millisecond,
		ProbeTimeout:  120 * time.Millisecond,
		MissLimit:     2,
		OnData: func(from uint8, frame []byte) {
			if from == 1 {
				gotCh <- bytes.Clone(frame)
			}
		},
	})
	if err != nil {
		t.Fatalf("NewPeerPool p2: %v", err)
	}
	defer p2.Close()

	_, p2Port, err := net.SplitHostPort(p2.LocalAddr().String())
	if err != nil {
		t.Fatalf("SplitHostPort: %v", err)
	}
	epV4 := net.JoinHostPort("127.0.0.1", p2Port)
	epV6 := net.JoinHostPort("::1", p2Port)

	p1.Start()
	p2.Start()

	p2.SyncPeers([]control.PeerInfo{{NodeID: 1, Role: control.RoleOversea, Dial: false}})
	p1.SyncPeers([]control.PeerInfo{{
		NodeID:       2,
		Role:         control.RoleOversea,
		Endpoint:     epV4,
		EndpointV6:   epV6,
		ActiveFamily: control.LinkFamilyV6,
		Dial:         true,
	}})

	// Wait until both v4 and v6 links are up and reporting RTT.
	deadline := time.Now().Add(4 * time.Second)
	bothUp := false
	for time.Now().Before(deadline) {
		ms := p1.SnapshotMetrics()
		up4, up6 := false, false
		for _, m := range ms {
			if m.PeerID == 2 && m.Up && m.Family == control.LinkFamilyV4 {
				up4 = true
			}
			if m.PeerID == 2 && m.Up && m.Family == control.LinkFamilyV6 {
				up6 = true
			}
		}
		if up4 && up6 {
			bothUp = true
			break
		}
		time.Sleep(40 * time.Millisecond)
	}
	if !bothUp {
		t.Skipf("dual-stack loopback v4+v6 unavailable in this test environment; metrics=%+v", p1.SnapshotMetrics())
	}

	if fam := p1.ActiveFamily(2); fam != control.LinkFamilyV6 {
		t.Fatalf("expected active family v6, got %q", fam)
	}

	sendCheck := func(tag string) {
		t.Helper()
		payload := []byte(tag)
		frame := make([]byte, wire.HeaderSize+len(payload))
		n, err := wire.EncodeDataFrame(frame, []uint8{2}, 0, payload)
		if err != nil {
			t.Fatalf("EncodeDataFrame: %v", err)
		}
		if err := p1.SendData(2, frame[:n]); err != nil {
			t.Fatalf("SendData(%s): %v", tag, err)
		}
		select {
		case recv := <-gotCh:
			if !bytes.Equal(recv[wire.HeaderSize:], payload) {
				t.Fatalf("payload mismatch: got %q want %q", recv[wire.HeaderSize:], payload)
			}
		case <-time.After(2 * time.Second):
			t.Fatalf("timed out waiting for %q", tag)
		}
	}
	sendCheck("via-v6")

	// Switch active family to v4 via PeerSync without disconnecting v6.
	p1.SyncPeers([]control.PeerInfo{{
		NodeID:       2,
		Role:         control.RoleOversea,
		Endpoint:     epV4,
		EndpointV6:   epV6,
		ActiveFamily: control.LinkFamilyV4,
		Dial:         true,
	}})
	if fam := p1.ActiveFamily(2); fam != control.LinkFamilyV4 {
		t.Fatalf("expected active family v4 after switch, got %q", fam)
	}
	sendCheck("via-v4")

	// Simulate active v4 failure while v6 remains healthy -> instant local failover to v6.
	p1.mu.Lock()
	s4 := p1.sessionsByLink[peerLinkKey{2, linkSlotV4}]
	p1.mu.Unlock()
	if s4 == nil {
		t.Fatal("missing v4 session")
	}
	s4.tracker.setConnected(false)
	p1.mu.Lock()
	_, _ = p1.recomputeActivePeerLocked(2)
	p1.mu.Unlock()

	if fam := p1.ActiveFamily(2); fam != control.LinkFamilyV6 {
		t.Fatalf("expected instant failover to v6, got %q", fam)
	}
	if !p1.IsPeerUp(2) {
		t.Fatal("expected peer 2 to remain up via v6 standby")
	}
	sendCheck("failover-v6")
}
